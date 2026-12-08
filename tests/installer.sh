#!/usr/bin/env bash
# Exercise the real release/config/rollback functions in an isolated directory.
# Download and systemd are replaced with deterministic boundary fixtures only.
set -euo pipefail
cd "$(dirname "$0")/.."
export INSTALLER_SOURCE="$PWD/install.sh"
TEST_DIRECTORY=$(mktemp -d)
export TEST_DIRECTORY
trap 'rm -rf "$TEST_DIRECTORY"; rm -f /run/lock/emby-proxy-install.lock 2>/dev/null || true' EXIT
python3 - <<'PY'
import os
import pty
import select
import signal
import subprocess
import time

script = 'source "$INSTALLER_SOURCE"; read_upstream "$1"'
for value, success in [
    ('https://origin.example.com', True),
    ('http://origin.example.net:8096/', True),
    ('http://127.0.0.1:8096', True),
    ('   ', False),
]:
    result = subprocess.run(['bash', '-c', script, 'test', value], capture_output=True, text=True, timeout=5)
    assert (result.returncode == 0) == success
    assert result.stdout.strip() == value if success else 'default_upstream' in result.stderr
for invalid in [
    'https://origin.example.com/path',
    'ftp://origin.example.com',
    'https://user:pass@origin.example.com',
    'https://origin.example.com?x=1',
    'https://origin.example.com#frag',
]:
    result = subprocess.run(['bash', '-c', script, 'test', invalid], capture_output=True, text=True, timeout=5)
    assert result.returncode != 0 and '不包含路径、凭据或查询参数' in result.stderr, result.stderr
# A noninteractive installation must demand an explicit upstream.
result = subprocess.run(['bash', '-c', script, 'test', ''], start_new_session=True,
                        capture_output=True, text=True, timeout=5)
assert result.returncode != 0 and 'default_upstream' in result.stderr
for value, success in [('', False), ('   ', False), ('https://origin.example.com', True)]:
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp('bash', ['bash', '-c', script, 'test', ''])
    output = b''
    sent = False
    deadline = time.monotonic() + 5
    try:
        while time.monotonic() < deadline:
            if not select.select([terminal], [], [], .1)[0]:
                continue
            try:
                chunk = os.read(terminal, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if not sent and '无默认值'.encode() in output:
                os.write(terminal, (value + '\n').encode())
                sent = True
        else:
            os.kill(pid, signal.SIGKILL)
            raise AssertionError('installer prompt timed out')
        _, status = os.waitpid(pid, 0)
        assert sent and (os.waitstatus_to_exitcode(status) == 0) == success, output
        if not success:
            assert b'default_upstream' in output
    finally:
        os.close(terminal)
PY

expect_fail() {
  local expected=$1
  shift
  if "$@" >"$TEST_DIRECTORY/failure.log" 2>&1; then
    printf 'Expected failure (%s): %s\n' "$expected" "$*" >&2
    exit 1
  fi
  grep -Fq -- "$expected" "$TEST_DIRECTORY/failure.log" || {
    printf 'Expected %s in failure log:\n' "$expected" >&2
    cat "$TEST_DIRECTORY/failure.log" >&2
    exit 1
  }
}

mkdir -p "$TEST_DIRECTORY/stubs"
cat > "$TEST_DIRECTORY/stubs/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$TEST_DIRECTORY/curl-args"
[[ "${CURL_FAIL:-0}" != 1 ]]
STUB
chmod +x "$TEST_DIRECTORY/stubs/curl"

cat > "$TEST_DIRECTORY/test-helpers.sh" <<'HELPERS'
#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../install.sh
source "$INSTALLER_SOURCE"
download https://example.com/release.tar.gz -o "$TEST_DIRECTORY/downloaded"
if CURL_FAIL=1 download https://example.com/release.tar.gz -o "$TEST_DIRECTORY/downloaded"; then
  exit 1
fi
READY_DELAY=0
attempts=0
systemctl() {
  [[ "$1" == is-active ]]
  attempts=$((attempts + 1))
  printf '%s\n' "$attempts" > "$TEST_DIRECTORY/ready-attempts"
  [[ "$attempts" -ge "${READY_SUCCEED_ON:-99}" ]]
}
READY_SUCCEED_ON=2 ready
[[ $(cat "$TEST_DIRECTORY/ready-attempts") == 2 ]]
attempts=0
if READY_SUCCEED_ON=99 ready; then
  exit 1
fi
[[ $(cat "$TEST_DIRECTORY/ready-attempts") == 8 ]]
HELPERS
PATH="$TEST_DIRECTORY/stubs:$PATH" bash "$TEST_DIRECTORY/test-helpers.sh"
cat > "$TEST_DIRECTORY/expected-curl-args" <<EOF
--proto
=https
--proto-redir
=https
--tlsv1.2
-fsSL
--retry
3
https://example.com/release.tar.gz
-o
$TEST_DIRECTORY/downloaded
EOF
cmp "$TEST_DIRECTORY/expected-curl-args" "$TEST_DIRECTORY/curl-args"

name=emby-proxy-x86_64-unknown-linux-musl.tar.gz
for version in 1 2 3 4; do
  directory="$TEST_DIRECTORY/fixture-$version"
  mkdir -p "$directory/content"
  printf '%040d\n' "$version" > "$directory/content/SOURCE_COMMIT"
  printf 'fixture\n' > "$directory/content/Cargo.lock"
  printf 'fixture\n' > "$directory/content/proxy.example.toml"
  printf '#!/usr/bin/env bash\n# version %s\nexit 0\n' "$version" > "$directory/content/emby-proxy"
  if [[ "$version" == 3 ]]; then echo '# fail-to-serve' >> "$directory/content/emby-proxy"; fi
  chmod +x "$directory/content/emby-proxy"
  tar -C "$directory/content" -czf "$directory/$name" emby-proxy SOURCE_COMMIT Cargo.lock proxy.example.toml
  (cd "$directory" && sha256sum "$name" > "$name.sha256")
done

cat > "$TEST_DIRECTORY/phase.sh" <<'PHASE'
#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../install.sh
source "$INSTALLER_SOURCE"
PHASE_ROOT="${PHASE_ROOT:-$TEST_DIRECTORY}"
BIN_ROOT="$PHASE_ROOT/bin"
CONFIG_ROOT="$PHASE_ROOT/config"
LOG_ROOT="$PHASE_ROOT/logs"
UNIT="$PHASE_ROOT/systemd/emby-proxy.service"
CLI="$PHASE_ROOT/local-bin/emby-proxy"
READY_DELAY=0
MODE=$1
version=$2
download() {
  local url=$1
  [[ "$2" == -o ]]
  if [[ "$url" == */latest ]]; then
    printf '{"tag_name":"%s"}\n' "${RELEASE_TAG:-v0.1.0}" > "$3"
  else
    cp "$TEST_DIRECTORY/fixture-$version/${url##*/}" "$3"
  fi
}
systemctl() {
  if [[ "$1" == is-active ]]; then
    [[ "${UNHEALTHY_ROLLBACK:-0}" != 1 ]] && ! grep -q fail-to-serve "$BIN_ROOT/current/emby-proxy"
  fi
}
if [[ "$MODE" == update ]]; then PREVIOUS=$(readlink -f "$BIN_ROOT/current"); fi
WORK=$(mktemp -d "$TEST_DIRECTORY/work.XXXXXXXX")
trap 'finish "$?"' EXIT
fetch_release
activate https://fixture.example 127.0.0.1:18080
PHASE

bash "$TEST_DIRECTORY/phase.sh" install 1 >/dev/null
[[ -L "$TEST_DIRECTORY/local-bin/emby-proxy" ]]
grep -Fq 'RuntimeDirectory=emby-proxy' "$TEST_DIRECTORY/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf"
grep -Fq 'default_upstream = "https://fixture.example"' "$TEST_DIRECTORY/config/proxy.toml"
mkdir -p "$TEST_DIRECTORY/logs"
echo 'keep my logs' > "$TEST_DIRECTORY/logs/existing"
echo '# operator customization' >> "$TEST_DIRECTORY/config/proxy.toml"
cp "$TEST_DIRECTORY/config/proxy.toml" "$TEST_DIRECTORY/expected-config"
echo '# operator unit customization' >> "$TEST_DIRECTORY/systemd/emby-proxy.service"
cp "$TEST_DIRECTORY/systemd/emby-proxy.service" "$TEST_DIRECTORY/expected-unit"
# Simulate an installation from before reload support was available.
rm -f "$TEST_DIRECTORY/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf"
bash "$TEST_DIRECTORY/phase.sh" update 2 >/dev/null
[[ $(cat "$TEST_DIRECTORY/bin/current/SOURCE_COMMIT") == "$(printf '%040d' 2)" ]]
cmp "$TEST_DIRECTORY/expected-config" "$TEST_DIRECTORY/config/proxy.toml"
cmp "$TEST_DIRECTORY/expected-unit" "$TEST_DIRECTORY/systemd/emby-proxy.service"
grep -Fq 'ExecReload=' "$TEST_DIRECTORY/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf"
grep -Fq 'keep my logs' "$TEST_DIRECTORY/logs/existing"
echo '# prior managed runtime settings' >> "$TEST_DIRECTORY/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf"
cp "$TEST_DIRECTORY/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf" "$TEST_DIRECTORY/expected-runtime"
if bash "$TEST_DIRECTORY/phase.sh" update 3 >"$TEST_DIRECTORY/failure.log" 2>&1; then
  echo 'Expected failed activation' >&2; exit 1
fi
[[ $(cat "$TEST_DIRECTORY/bin/current/SOURCE_COMMIT") == "$(printf '%040d' 2)" ]]
cmp "$TEST_DIRECTORY/expected-config" "$TEST_DIRECTORY/config/proxy.toml"
cmp "$TEST_DIRECTORY/expected-runtime" "$TEST_DIRECTORY/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf"
printf tampered >> "$TEST_DIRECTORY/fixture-1/$name"
if bash "$TEST_DIRECTORY/phase.sh" update 1 >"$TEST_DIRECTORY/failure.log" 2>&1; then
  echo 'Expected checksum rejection' >&2; exit 1
fi
[[ $(cat "$TEST_DIRECTORY/bin/current/SOURCE_COMMIT") == "$(printf '%040d' 2)" ]]

# Re-fetching an already staged release succeeds when binary matches, and rejects mismatched binaries.
bash "$TEST_DIRECTORY/phase.sh" update 2 >/dev/null
mkdir -p "$TEST_DIRECTORY/fixture-2-mismatch/content"
printf '%040d\n' 2 > "$TEST_DIRECTORY/fixture-2-mismatch/content/SOURCE_COMMIT"
printf 'fixture\n' > "$TEST_DIRECTORY/fixture-2-mismatch/content/Cargo.lock"
printf 'fixture\n' > "$TEST_DIRECTORY/fixture-2-mismatch/content/proxy.example.toml"
printf '#!/usr/bin/env bash\n# altered binary\nexit 0\n' > "$TEST_DIRECTORY/fixture-2-mismatch/content/emby-proxy"
chmod +x "$TEST_DIRECTORY/fixture-2-mismatch/content/emby-proxy"
tar -C "$TEST_DIRECTORY/fixture-2-mismatch/content" -czf "$TEST_DIRECTORY/fixture-2-mismatch/$name" \
  emby-proxy SOURCE_COMMIT Cargo.lock proxy.example.toml
(cd "$TEST_DIRECTORY/fixture-2-mismatch" && sha256sum "$name" > "$name.sha256")
expect_fail '同一源码版本对应的已安装程序不一致。' bash "$TEST_DIRECTORY/phase.sh" update 2-mismatch

# Additional fetch_release validation errors.
expect_fail 'GitHub 返回了无效版本号。' env RELEASE_TAG=0.1.0 bash "$TEST_DIRECTORY/phase.sh" update 2
mkdir -p "$TEST_DIRECTORY/fixture-bad-sha"
cp "$TEST_DIRECTORY/fixture-2/$name" "$TEST_DIRECTORY/fixture-bad-sha/$name"
printf 'not-a-valid-sha256  %s\n' "$name" > "$TEST_DIRECTORY/fixture-bad-sha/$name.sha256"
expect_fail '无效的 SHA256 校验文件。' bash "$TEST_DIRECTORY/phase.sh" update bad-sha

mkdir -p "$TEST_DIRECTORY/fixture-bad-members/content"
cp "$TEST_DIRECTORY/fixture-2/content/"* "$TEST_DIRECTORY/fixture-bad-members/content/"
printf 'unexpected\n' > "$TEST_DIRECTORY/fixture-bad-members/content/extra.txt"
tar -C "$TEST_DIRECTORY/fixture-bad-members/content" -czf "$TEST_DIRECTORY/fixture-bad-members/$name" \
  emby-proxy SOURCE_COMMIT Cargo.lock proxy.example.toml extra.txt
(cd "$TEST_DIRECTORY/fixture-bad-members" && sha256sum "$name" > "$name.sha256")
expect_fail '发布包内容与预期不符。' bash "$TEST_DIRECTORY/phase.sh" update bad-members

mkdir -p "$TEST_DIRECTORY/fixture-bad-commit/content"
cp "$TEST_DIRECTORY/fixture-2/content/"* "$TEST_DIRECTORY/fixture-bad-commit/content/"
printf 'short-commit\n' > "$TEST_DIRECTORY/fixture-bad-commit/content/SOURCE_COMMIT"
tar -C "$TEST_DIRECTORY/fixture-bad-commit/content" -czf "$TEST_DIRECTORY/fixture-bad-commit/$name" \
  emby-proxy SOURCE_COMMIT Cargo.lock proxy.example.toml
(cd "$TEST_DIRECTORY/fixture-bad-commit" && sha256sum "$name" > "$name.sha256")
expect_fail '发布包缺少有效源码版本。' bash "$TEST_DIRECTORY/phase.sh" update bad-commit

# Rollback when update fails and previous service also fails health check.
expect_fail '更新失败，旧版本已恢复，但服务未恢复健康' env UNHEALTHY_ROLLBACK=1 bash "$TEST_DIRECTORY/phase.sh" update 3
[[ $(cat "$TEST_DIRECTORY/bin/current/SOURCE_COMMIT") == "$(printf '%040d' 2)" ]]

# Rollback on failed fresh install cleans up runtime drop-in, CLI symlink, current symlink, config, and unit.
expect_fail '安装未成功，已撤回本次创建的配置和服务。' env PHASE_ROOT="$TEST_DIRECTORY/fresh-fail" bash "$TEST_DIRECTORY/phase.sh" install 3
[[ ! -e "$TEST_DIRECTORY/fresh-fail/systemd/emby-proxy.service.d/10-emby-proxy-runtime.conf" ]]
[[ ! -e "$TEST_DIRECTORY/fresh-fail/local-bin/emby-proxy" && ! -L "$TEST_DIRECTORY/fresh-fail/local-bin/emby-proxy" ]]
[[ ! -e "$TEST_DIRECTORY/fresh-fail/bin/current" && ! -L "$TEST_DIRECTORY/fresh-fail/bin/current" ]]
[[ ! -e "$TEST_DIRECTORY/fresh-fail/config/proxy.toml" ]]
[[ ! -e "$TEST_DIRECTORY/fresh-fail/systemd/emby-proxy.service" ]]

# CLI path collision checks (regular file and symlink pointing elsewhere).
mkdir -p "$TEST_DIRECTORY/cli-file/local-bin"
printf '#!/usr/bin/env bash\n' > "$TEST_DIRECTORY/cli-file/local-bin/emby-proxy"
expect_fail '命令路径已被其他程序占用，停止安装。' env PHASE_ROOT="$TEST_DIRECTORY/cli-file" bash "$TEST_DIRECTORY/phase.sh" install 2
mkdir -p "$TEST_DIRECTORY/cli-link/local-bin"
ln -s /bin/true "$TEST_DIRECTORY/cli-link/local-bin/emby-proxy"
expect_fail '命令路径已被其他程序占用，停止安装。' env PHASE_ROOT="$TEST_DIRECTORY/cli-link" bash "$TEST_DIRECTORY/phase.sh" install 2

# Direct entrypoint and CLI argument parsing checks in main.
expect_fail '用法：sudo bash install.sh' bash "$INSTALLER_SOURCE"
expect_fail '--upstream 缺少值' bash "$INSTALLER_SOURCE" install --upstream
expect_fail '--listen 缺少值' bash "$INSTALLER_SOURCE" install --listen
expect_fail '未知参数：--unknown' bash "$INSTALLER_SOURCE" install --unknown

# EUID and full main execution checks using tiny uid/gid preload shims
# (getresuid/getresgid cover Bash 5.3+, which stopped calling getuid/geteuid).
cat > "$TEST_DIRECTORY/stubs/nonroot.c" <<'C'
#define _GNU_SOURCE
#include <unistd.h>
uid_t getuid(void) { return 1000; }
uid_t geteuid(void) { return 1000; }
gid_t getgid(void) { return 1000; }
gid_t getegid(void) { return 1000; }
int getresuid(uid_t *r, uid_t *e, uid_t *s) { if (r) *r = 1000; if (e) *e = 1000; if (s) *s = 1000; return 0; }
int getresgid(gid_t *r, gid_t *e, gid_t *s) { if (r) *r = 1000; if (e) *e = 1000; if (s) *s = 1000; return 0; }
C
cat > "$TEST_DIRECTORY/stubs/fakeroot.c" <<'C'
#define _GNU_SOURCE
#include <unistd.h>
uid_t getuid(void) { return 0; }
uid_t geteuid(void) { return 0; }
gid_t getgid(void) { return 0; }
gid_t getegid(void) { return 0; }
int getresuid(uid_t *r, uid_t *e, uid_t *s) { if (r) *r = 0; if (e) *e = 0; if (s) *s = 0; return 0; }
int getresgid(gid_t *r, gid_t *e, gid_t *s) { if (r) *r = 0; if (e) *e = 0; if (s) *s = 0; return 0; }
C
gcc -O2 -shared -fPIC "$TEST_DIRECTORY/stubs/nonroot.c" -o "$TEST_DIRECTORY/stubs/nonroot.so"
gcc -O2 -shared -fPIC "$TEST_DIRECTORY/stubs/fakeroot.c" -o "$TEST_DIRECTORY/stubs/fakeroot.so"
NONROOT_PRELOAD="$TEST_DIRECTORY/stubs/nonroot.so${LD_PRELOAD:+:$LD_PRELOAD}"
FAKEROOT_PRELOAD="$TEST_DIRECTORY/stubs/fakeroot.so${LD_PRELOAD:+:$LD_PRELOAD}"

expect_fail '请使用 root 或 sudo 运行。' \
  env LD_PRELOAD="$NONROOT_PRELOAD" bash "$INSTALLER_SOURCE" install --upstream https://origin.example.com

cat > "$TEST_DIRECTORY/main-run.sh" <<'MAINRUN'
#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../install.sh
source "$INSTALLER_SOURCE"
MAIN_ROOT="${MAIN_ROOT:-$TEST_DIRECTORY/main-run}"
BIN_ROOT="$MAIN_ROOT/bin"
CONFIG_ROOT="$MAIN_ROOT/config"
LOG_ROOT="$MAIN_ROOT/logs"
UNIT="$MAIN_ROOT/systemd/emby-proxy.service"
CLI="$MAIN_ROOT/local-bin/emby-proxy"
READY_DELAY=0
FIXTURE_VERSION="${FIXTURE_VERSION:-4}"
download() {
  local url=$1
  [[ "$2" == -o ]]
  if [[ "$url" == */latest ]]; then
    printf '{"tag_name":"v0.1.0"}\n' > "$3"
  else
    cp "$TEST_DIRECTORY/fixture-$FIXTURE_VERSION/${url##*/}" "$3"
  fi
}
systemctl() {
  if [[ "$1" == is-active ]]; then
    ! grep -q fail-to-serve "$BIN_ROOT/current/emby-proxy"
  fi
}
main "$@"
MAINRUN

mkdir -p "$TEST_DIRECTORY/stubs/darwin-bin" "$TEST_DIRECTORY/stubs/arm-bin"
printf '#!/usr/bin/env bash\nprintf "Darwin\\n"\n' > "$TEST_DIRECTORY/stubs/darwin-bin/uname"
chmod +x "$TEST_DIRECTORY/stubs/darwin-bin/uname"
cat > "$TEST_DIRECTORY/stubs/arm-bin/uname" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == -s ]]; then printf 'Linux\n'; else printf 'aarch64\n'; fi
STUB
chmod +x "$TEST_DIRECTORY/stubs/arm-bin/uname"

expect_fail '目前发布包支持 Linux x86_64。' \
  env PATH="$TEST_DIRECTORY/stubs/darwin-bin:$PATH" LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com
expect_fail '目前发布包支持 Linux x86_64。' \
  env PATH="$TEST_DIRECTORY/stubs/arm-bin:$PATH" LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com

(
  exec 8>/run/lock/emby-proxy-install.lock
  flock -x 8
  expect_fail '另一个安装或更新操作正在运行。' \
    env LD_PRELOAD="$FAKEROOT_PRELOAD" bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com 8>&-
)
rm -f /run/lock/emby-proxy-install.lock 2>/dev/null || true

mkdir -p "$TEST_DIRECTORY/main-existing/config"
printf 'default_upstream = "https://origin.example.com"\n' > "$TEST_DIRECTORY/main-existing/config/proxy.toml"
expect_fail '检测到已有安装，请使用 update；不会覆盖现有配置。' \
  env MAIN_ROOT="$TEST_DIRECTORY/main-existing" LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com

expect_fail '监听地址必须为 IP:端口。' \
  env LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com --listen invalid

expect_fail 'update 保留原配置，不接受配置参数。' \
  env LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" update --upstream https://origin.example.com
expect_fail 'update 保留原配置，不接受配置参数。' \
  env LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" update --listen 127.0.0.1:18080

expect_fail '未找到完整安装，请先安装。' \
  env MAIN_ROOT="$TEST_DIRECTORY/main-empty" LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" update

mkdir -p "$TEST_DIRECTORY/main-broken/config" "$TEST_DIRECTORY/main-broken/systemd" "$TEST_DIRECTORY/main-broken/bin/releases/empty"
printf 'default_upstream = "https://origin.example.com"\n' > "$TEST_DIRECTORY/main-broken/config/proxy.toml"
printf '[Unit]\n' > "$TEST_DIRECTORY/main-broken/systemd/emby-proxy.service"
ln -s "$TEST_DIRECTORY/main-broken/bin/releases/empty" "$TEST_DIRECTORY/main-broken/bin/current"
expect_fail '当前版本不存在，停止更新。' \
  env MAIN_ROOT="$TEST_DIRECTORY/main-broken" LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" update

mkdir -p "$TEST_DIRECTORY/stubs/no-jq-bin"
for tool in bash sh env uname flock mktemp rm cat mkdir ln mv cp chmod install tar gzip sort sha256sum cmp readlink dirname sleep grep curl; do
  ln -sf "$(command -v "$tool")" "$TEST_DIRECTORY/stubs/no-jq-bin/$tool"
done
expect_fail '请先安装 curl、jq、ca-certificates。' \
  env PATH="$TEST_DIRECTORY/stubs/no-jq-bin" LD_PRELOAD="$FAKEROOT_PRELOAD" \
  bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com --listen 127.0.0.1:18080

REAL_JQ=$(command -v jq)
export REAL_JQ
cat > "$TEST_DIRECTORY/stubs/no-jq-bin/apt-get" <<'APT'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$TEST_DIRECTORY/apt.log"
if [[ "${1:-}" == install ]]; then
  [[ "${DEBIAN_FRONTEND:-}" == noninteractive ]]
  ln -sf "$REAL_JQ" "$TEST_DIRECTORY/stubs/no-jq-bin/jq"
fi
APT
chmod +x "$TEST_DIRECTORY/stubs/no-jq-bin/apt-get"

env PATH="$TEST_DIRECTORY/stubs/no-jq-bin" LD_PRELOAD="$FAKEROOT_PRELOAD" FIXTURE_VERSION=4 \
  bash "$TEST_DIRECTORY/main-run.sh" install --upstream https://origin.example.com --listen 127.0.0.1:18080 >/dev/null
grep -Fq 'update -qq' "$TEST_DIRECTORY/apt.log"
grep -Fq 'install -y --no-install-recommends curl jq ca-certificates' "$TEST_DIRECTORY/apt.log"
[[ $(cat "$TEST_DIRECTORY/main-run/bin/current/SOURCE_COMMIT") == "$(printf '%040d' 4)" ]]
grep -Fq 'default_upstream = "https://origin.example.com"' "$TEST_DIRECTORY/main-run/config/proxy.toml"
grep -Fq 'listen = "127.0.0.1:18080"' "$TEST_DIRECTORY/main-run/config/proxy.toml"

env LD_PRELOAD="$FAKEROOT_PRELOAD" FIXTURE_VERSION=2 \
  bash "$TEST_DIRECTORY/main-run.sh" update >/dev/null
[[ $(cat "$TEST_DIRECTORY/main-run/bin/current/SOURCE_COMMIT") == "$(printf '%040d' 2)" ]]
grep -Fq 'default_upstream = "https://origin.example.com"' "$TEST_DIRECTORY/main-run/config/proxy.toml"
rm -f /run/lock/emby-proxy-install.lock 2>/dev/null || true

# Exercise scripts/package.sh in an isolated clone.
git clone -q "$PWD" "$TEST_DIRECTORY/pkg-repo"
mkdir -p "$TEST_DIRECTORY/pkg-repo/target/x86_64-unknown-linux-musl/release"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TEST_DIRECTORY/pkg-repo/target/x86_64-unknown-linux-musl/release/emby-proxy"
chmod +x "$TEST_DIRECTORY/pkg-repo/target/x86_64-unknown-linux-musl/release/emby-proxy"
bash "$TEST_DIRECTORY/pkg-repo/scripts/package.sh"
(cd "$TEST_DIRECTORY/pkg-repo/dist" && sha256sum -c "emby-proxy-x86_64-unknown-linux-musl.tar.gz.sha256" >/dev/null)
[[ $(tar -tzf "$TEST_DIRECTORY/pkg-repo/dist/emby-proxy-x86_64-unknown-linux-musl.tar.gz" | LC_ALL=C sort) == $'Cargo.lock\nSOURCE_COMMIT\nemby-proxy\nproxy.example.toml' ]]
mkdir -p "$TEST_DIRECTORY/pkg-extracted"
tar -xzf "$TEST_DIRECTORY/pkg-repo/dist/emby-proxy-x86_64-unknown-linux-musl.tar.gz" -C "$TEST_DIRECTORY/pkg-extracted"
[[ $(cat "$TEST_DIRECTORY/pkg-extracted/SOURCE_COMMIT") == "$(git -C "$TEST_DIRECTORY/pkg-repo" rev-parse HEAD)" ]]

if bash "$TEST_DIRECTORY/pkg-repo/scripts/package.sh" invalid-target >"$TEST_DIRECTORY/failure.log" 2>&1; then
  echo 'Expected unsupported target failure' >&2; exit 1
fi
if bash "$TEST_DIRECTORY/pkg-repo/scripts/package.sh" aarch64-unknown-linux-musl >"$TEST_DIRECTORY/failure.log" 2>&1; then
  echo 'Expected missing binary failure' >&2; exit 1
fi
echo '# dirty tracked file' >> "$TEST_DIRECTORY/pkg-repo/README.md"
if bash "$TEST_DIRECTORY/pkg-repo/scripts/package.sh" >"$TEST_DIRECTORY/failure.log" 2>&1; then
  echo 'Expected dirty working tree failure' >&2; exit 1
fi
git -C "$TEST_DIRECTORY/pkg-repo" add README.md
if bash "$TEST_DIRECTORY/pkg-repo/scripts/package.sh" >"$TEST_DIRECTORY/failure.log" 2>&1; then
  echo 'Expected staged diff failure' >&2; exit 1
fi

printf 'PASS: installer, configuration preservation, update, failed-start rollback, checksum rejection, main CLI and packaging\n'
