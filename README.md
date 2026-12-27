# emby-proxy

Rust 流式反向代理。**不内置任何回源地址**，必须在配置文件中显式填写
`default_upstream`。未知或缺少 Host 时使用这个已配置的回源。
文中的 `example.com`、`example.net` 及其子域名均为示例，请替换为自己的地址。

## 使用

Linux x86_64、systemd 主机可直接安装最新 GitHub Release：

```sh
curl -fsSL https://raw.githubusercontent.com/j20000105/emby-proxy/main/install.sh -o /tmp/emby-proxy-install.sh
sudo bash /tmp/emby-proxy-install.sh install
```

安装会提示填写代理目标地址，**必填且无默认值**，空输入会报错退出。
默认监听 80。也可通过 `install --upstream https://example.com --listen 0.0.0.0:80`
无交互安装。目标为 HTTP(S) 源站地址，不带路径、查询参数或密码。
安装前需释放监听端口；脚本不会卸载其他代理程序。

更新到最新 Release 并重启（保留全部现有配置和日志）：

```sh
curl -fsSL https://raw.githubusercontent.com/j20000105/emby-proxy/main/install.sh -o /tmp/emby-proxy-install.sh
sudo bash /tmp/emby-proxy-install.sh update
```

脚本核对 SHA256，并在新程序通过配置检查后原子切换 `current`。
新服务启动失败时恢复旧二进制并重启。配置位于
`/etc/emby-proxy/proxy.toml`，版本目录为
`/usr/local/lib/emby-proxy/releases/<源码提交号>`，日志位于
`/var/log/emby-proxy/`。命令入口为 `/usr/local/bin/emby-proxy`。
更新保留配置和原 systemd 单元，通过受管的
`emby-proxy.service.d/10-emby-proxy-runtime.conf` 添加重载命令及运行目录；
失败时同时恢复这个文件。应用未来若需要配置迁移，配置校验失败会在切换前
终止。旧版本保留供回滚。

从源码运行，先复制配置模板并填写自己的回源地址：

```sh
cargo build --release --locked
cp examples/proxy.toml proxy.toml
# 编辑 proxy.toml，填写 default_upstream，并设置可写的日志和控制 socket 路径。
./target/release/emby-proxy --config proxy.toml --check-config
./target/release/emby-proxy --config proxy.toml
```

没有指定 `--config` 时读取 `/etc/emby-proxy/proxy.toml`。文件缺失、
`default_upstream` 缺失或为空时，程序在监听端口前以非零状态退出，
标准错误日志会提示缺失配置；systemd 安装可用 `journalctl -u emby-proxy`
查看。配置有效后才初始化滚动日志。`--check-config` 执行相同的校验。
部署工具可使用 `--check-config-json`，只输出配置有效及播放鉴权是否启用的
布尔值，不启动服务，也不输出 URL 或其他配置内容。
模板中的回源值故意留空，不可直接用于启动；已填写回源的现有配置仍可使用。

配置支持监听地址、按域名匹配、请求体上限、连接/读取超时和日志目录。
请求体默认每个最多 16 MiB，并用 `max_buffered_request_bytes` 限制总计
64 MiB 的并发请求体预留量；超出时返回 503，空请求和视频响应不占此预算。
监听端口可配置，TLS 在回源连接上校验。入口默认 HTTP，可另开 HTTPS 入口，见下节。
独立域名回源通过 TOML `[routes]` 配置；忽略 Host 大小写和端口。
程序不使用环境变量中的 HTTP 代理。

## 可选 HTTPS 入口与严格域名模式

```toml
# 可选：设为 "" 关闭明文 HTTP 监听（须同时配置 tls_listen，不响应明文、不重定向）。
listen = ""
tls_listen = "0.0.0.0:443"
tls_certificate = "/etc/emby-proxy/tls/fullchain.pem"
tls_private_key = "/etc/emby-proxy/tls/privkey.pem"
# 可选：仅允许精确列出的域名完成 TLS 握手与请求转发（省略时保持兼容旧行为）。
tls_allowed_hosts = ["edge.example.com"]
# 可选：显式开启 HTTPS 入口的 HTTP/2（ALPN h2，默认关闭以保持旧实例 http/1.1 行为不变）。
tls_http2 = true
```

`tls_listen`、`tls_certificate`、`tls_private_key` 三项必须同时设置或同时省略；
省略时只有 HTTP 入口，行为与以前相同。`listen` 与 `tls_listen` 至少启用一项；
当两者同时启用时，转发逻辑一致，发给源站的 `X-Forwarded-Proto` 分别为 `http` 和 `https`。
`--check-config-json` 只输出布尔字段（`valid`、`http_enabled`、`tls_enabled`、
`tls_strict_hosts_enabled`、`tls_http2_enabled`、`client_ip_forwarding_enabled`、
`playback_auth_enabled`），不输出 URL、域名、头名或任何私钥内容。

证书文件为 PEM：证书链（叶证书在前）及其私钥（PKCS#8、PKCS#1 RSA 或
SEC1 EC），路径须为绝对路径。启动和 `--check-config` 都会加载并核对公私钥
匹配。程序本身不申请证书，由外部 ACME 客户端续期：原子替换两个文件后执行
`emby-proxy reload` 或 `systemctl reload emby-proxy`。reload 随整份配置重新
加载并核对证书，之后的新握手使用新证书，已建立的连接（包括正在播放的视频流）
不受影响；文件缺失、格式错误或公私钥不匹配时整份 reload 被拒绝，继续使用
旧证书。证书路径和 `tls_allowed_hosts` 可热重载，增删或修改 `listen`、`tls_listen`
或 `tls_http2` 需要重启。

HTTPS 入口默认仅公布 `http/1.1`（与旧版本一致）；显式设置 `tls_http2 = true` 后按 TLS
ALPN 严格绑定协议：协商 `h2` 时仅运行 HTTP/2（不启用 Extended CONNECT，并将 HTTP/2
拆分的多条 `Cookie` 在校验后按 RFC 9113 以 `; ` 合并再转发），协商 `http/1.1` 或未协商
ALPN 时仅运行 HTTP/1.1（保留 Emby WebSocket 升级）；明文 HTTP 入口始终仅运行 HTTP/1.1。
停机排空受 15 秒上限保护，防止未完成握手或无响应连接阻塞退出。TLS 1.2/1.3 使用 rustls
的安全默认套件。握手在独立任务中完成，限时 10 秒，最多并发 1024 个握手，慢速或无响应的
客户端不会阻塞其他连接。

设置 `tls_allowed_hosts` 后，HTTPS 启用严格精确域名模式（不接受通配符、端口、URL
或 IP 字面量，仅忽略大小写与单个末尾句点）：

- 裸 IP 访问、空 SNI、未知域名或未显式列出的子域名在 TLS 握手阶段直接拒绝，不发送任何证书。
- 握手后的 HTTP/1.1 `Host` 或 HTTP/2 `:authority`（同时提供 `Host` 时必须一致）必须规范化
  且与已协商 SNI 完全一致，禁止未知主机回退到默认回源；缺失、畸形或冲突返回 `400`，
  与 SNI 不一致或不在白名单返回 `421`。

服务以 systemd `DynamicUser` 运行时，让私钥仅对一个固定组可读（如 `root:<组> 0640`），
并在单元中加 `SupplementaryGroups=<组>`，不要把私钥设为所有人可读。

## 可选真实客户端 IP 透传与请求头清理

```toml
client_ip_header = "X-Client-IP"
client_ip_forward_hosts = ["origin.example.com", "media.example.com"]
strip_request_headers = ["X-Origin-Auth", "X-Client-Proxy"]
```

- `client_ip_header` 与 `client_ip_forward_hosts` 必须成对配置或同时省略；未配置时行为不变
  （继续沿用原有首跳 `X-Forwarded-For`）。启用后不再发送 `X-Forwarded-For`，真实客户端 IP
  仅通过 `client_ip_header` 发给明确授权的目标，未授权首跳与跳转均不收到真实 IP。
- 入站请求在转发前先移除 hop-by-hop 头（含 `Connection` 提名头的连字符/下划线别名）、
  `X-Forwarded-*` 族及其他常见真实 IP 头、所配置的 `client_ip_header` 以及
  `strip_request_headers` 中的全部同名头与连字符/下划线别名（例如 `X_Client_IP`、
  `X_Origin_Auth`），确保客户端无法伪造或偷渡来源标识、鉴权头或内部标记。
- 仅当目标为精确列在 `client_ip_forward_hosts` 的 HTTPS 主机时（本地测试启用
  `allow_private_upstreams = true` 时允许 HTTP），才用真实 TCP 对端地址的单值规范化
  IPv4/IPv6（IPv4-mapped IPv6 自动规范为 IPv4，无端口、无重复、无列表）逐跳重建
  `client_ip_header`。
- 跨源跟随允许的重定向（例如播放节点）时，依然严格剥离客户端认证头（`Authorization`、
  `X-Emby-Token`、`Cookie` 等），仅当跳转目标也在 `client_ip_forward_hosts` 内时专门重新生成
  单值客户端 IP 头；未列出的外部重定向（例如第三方 CDN）直接返回给客户端，不发请求也不泄露该头。
- `client_ip_header`、`client_ip_forward_hosts`、`strip_request_headers` 与 `tls_allowed_hosts`
  及证书随同一运行快照原子热重载。
- `client_ip_header` 禁止使用保留的协议、认证或标准转发头；`strip_request_headers` 禁止
  包含 HTTP 帧控制头、代理生成的转发/鉴权固定头或与 `client_ip_header` 冲突的规范头名。

## 可选播放鉴权

在 TOML 顶层设置 `playback_auth_url` 即启用；省略或设为 `""` 时保持普通反代。
该地址由运维指定，必须可信且能校验本实例所有回源使用的 Emby token。
生产地址要求 HTTPS，不得包含用户名、密码、query 或 fragment。例如：

```toml
playback_auth_url = "https://origin.example.com/System/Ext/PlaybackAccess"
```

只对 `/[emby/]Videos/{id}/stream`、`original` 及其扩展名/兼容路径族检查，
包括 HEAD、Range、编码等价路径、旧前缀和重定向进入该接口的请求。登录、
目录、图片、PlaybackInfo、独立的 HLS/音频/Items Download 不进行此校验。
已有签名媒体链接和直接访问源站不由这项功能控制。

代理向鉴权地址发送空体 POST，以 `X-Emby-Token` 提交实际播放凭据。仅 204
允许；401/403 拒绝。这三种响应均须为空体并带 `Cache-Control: no-store`；
缺少该标记、非空正文、其他状态、重定向或故障返回 503。请求使用固定
`emby-proxy/<version> playback-auth` User-Agent。鉴权服务须复用自己的
用户身份和白名单政策，不能信任客户端 UserId/DeviceId。代理会核对所有已知
query、header、Authorization、Cookie 凭据，冲突或缺失在本地返回 403。
Emby/MediaBrowser Authorization 中仅设备信息、没有 Token 的参数列表可与
其他凭据载体共存。token 最长 256 个可见 ASCII 字节，不允许内部空白。

每个进程按 token 的 SHA-256 摘要缓存成功结果 **24 小时**，从成功响应时起
计算，命中不续期；失败不缓存，并发首次校验合并。重启/reload 清空缓存，
已有传输继续；撤权最多延迟 24 小时，立即撤权需 reload。未过期命中可在
鉴权服务故障时继续使用，过期后失败关闭。最多保留 10,000 个成功/进行中
条目，不提前淘汰有效成功；满时拒绝新 token（503）。进程最多 32 个鉴权
请求、512 个等待者，许可跨 reload 共享，一次检查总限时 5 秒。

本地拒绝包含 `X-Emby-Proxy-Gate`，无 Location/WWW-Authenticate，且禁止缓存。
日志只记录 gate 状态，不记录 token、摘要、Cookie、查询串或签名地址。
先用临时实例验证白名单允许、普通用户拒绝和真实 Range/HEAD，再启用生产。
若要回滚鉴权服务到不支持该端点的版本，先清空代理的 URL 并 reload。

## 配置管理与重载

命令默认操作 `/etc/emby-proxy/proxy.toml`，可用 `--config FILE` 指定其他文件。
配置管理不依赖服务运行，只修改磁盘文件，**不会自动 reload**：

```sh
sudo emby-proxy route list
sudo emby-proxy route get example.com
sudo emby-proxy route add example.com https://origin.example.com
sudo emby-proxy route update example.com https://new-origin.example.com
sudo emby-proxy route delete example.com
sudo emby-proxy default                        # 查询默认回源
sudo emby-proxy default https://origin.example.com     # 修改默认回源
```

`list` 输出包含默认回源和显式映射的 JSON。域名精确匹配，忽略大小写、尾部
单个句点和有效端口；不支持通配符。`add` 要求域名不存在，`update/delete/get`
要求已有显式映射。修改前后都会完整校验 TOML，保留未删除项的注释、文件权限
和所有者，以文件锁串行处理并发写入，再原子替换文件。命令拒绝修改符号链接，
可通过 `--config` 指定其真实目标；手动编辑器也应采用原子保存。

修改完成后手动应用：

```sh
sudo emby-proxy --check-config   # 可选：单独检查文件
sudo emby-proxy reload           # 校验成功后才重载；等待服务确认
# 或 sudo systemctl reload emby-proxy
```

`reload` 先校验 TOML 格式、未知字段、域名冲突、回源 URL 和数值范围，再通过
本机 Unix socket 请求运行进程重复校验、构建新回源客户端并一次性切换。
成功后新请求使用新配置，已有视频流和 WebSocket 继续运行，进程 PID 不变。
任何校验失败都会返回非零退出码并保留整份旧运行配置，不会只应用部分改动。
查询命令显示磁盘配置；保存文件后尚未 reload 的内容不会影响运行中的路由。

可热重载：默认回源、域名映射、跳转次数、重定向域名策略、连接/读取超时、单请求体大小、
内网回源策略、HTTPS 证书文件及其内容、`tls_allowed_hosts`、`client_ip_header`、
`client_ip_forward_hosts`、`strip_request_headers`。超时范围为 1–86400 秒。
`listen`、`tls_listen`、`log_directory`、`log_retention_days`、`max_buffered_request_bytes`、
`control_socket` 在启动时建立资源，修改后必须 `systemctl restart emby-proxy`；
此时 `reload` 会拒绝整份变更。服务启动前也会校验配置。

默认控制 socket 为 `/run/emby-proxy/control.sock`，权限 `0600`，仅 root 或
服务自身用户可以调用，没有网络管理端口。自定义多个实例应使用不同的绝对
socket 路径和日志目录；本地开发需配置可写路径。`reload --socket PATH` 可
显式选择旧 socket 取得校验结果，仍会检查配置文件是否属于目标进程。

## 转发行为

- 在 TOML 顶层（`[routes]` 之前）设置
  `redirect_follow_domains = ["example.com"]`：仅在重定向目标为该域名或其
  任意层级子域名时，由服务器跟随并转发内容。其他目标直接返回原始 3xx
  状态、签名 `Location` 和流式响应体，不请求该目标。
  策略适用于 301、302、303、307、308，每一跳重新判断；最多跟随 10 跳，
  跟随链循环返回 502。设为 `[]` 则所有重定向都交给客户端。
  匹配忽略域名大小写、单个末尾句点和目标 URL 端口，按完整 DNS 标签匹配，
  不会命中 `example.net` 或 `example.com.example.net`。只检查 Location 主机名，
  不检查 DNS CNAME；`cdn.example.net` 等其他域名都直接返回。
  配置项只接受域名，不接受 URL、IP、端口或 `*.` 通配符。
  绝对签名地址原样保留，相对地址按上游 URL 转成绝对地址。
  WebSocket 握手仍不跟随或直传重定向；修改后执行 `emby-proxy reload` 生效。
  为兼容旧配置，省略 `redirect_follow_domains` 时保留原有行为：默认全部
  跟随，或按 v0.3 的 `redirect_passthrough_domains` 排除指定域名。
  新列表不能与非空旧列表同时配置；迁移时删除旧项并写入新项。
- 视频响应逐块转发，保留 Range、Content-Range、Content-Length、HEAD
  和压缩字节；不对整个视频进行缓冲。WebSocket 双向转发。
- 跨站重定向只保留播放/缓存协商所需头，不转发 Emby 令牌、Cookie
  或 Authorization；跨站保留非空请求体的跳转被拒绝。
- 默认禁止回源内网、回环、链路本地及特殊用途地址，连接使用经过过滤的
  DNS 结果。`allow_private_upstreams = true` 仅供可信内网和本地测试。
- 读取超时作用于等待上游数据的空闲阶段，不限制视频总时长。
- JSON 日志按 UTC 日期滚动，启动和每小时清理过期日志，最多保留最近
  30 个日期。记录请求 ID、协议版本、类型、状态、重定向次数、客户端 IP 透传标记与跳数、
  固定拒绝原因枚举、流量和时长；仅在显式启用 `tls_allowed_hosts` 或 `client_ip_header`
  时额外记录规范化 `client_ip`（未启用旧实例保持不记录）。不记录查询参数、认证头、
  外部重定向目标主机、剥离头取值或签名 URL。

## 验证与构建

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
ruff check tests/
pyright
cargo build --locked
python3 tests/protocol.py target/debug/emby-proxy
python3 tests/playback_auth.py target/debug/emby-proxy
python3 tests/follow_redirects.py target/debug/emby-proxy
python3 tests/management.py target/debug/emby-proxy
python3 tests/startup.py target/debug/emby-proxy
python3 tests/tls.py target/debug/emby-proxy
python3 tests/strict_tls_client_ip.py target/debug/emby-proxy
bash tests/installer.sh
```

真实播放校验支持同一跟随策略（fixture 从标准输入读取，不打印认证信息）：

```sh
python3 tests/live_playback.py --proxy http://127.0.0.1:18080 \
  --origin https://origin.example.com \
  --follow-domains example.com < /private/playback-fixture.json
```

若源站限制客户端，两个真实播放校验器 `live_playback.py` 和
`live_playback_access.py` 都可用 `--user-agent` 指定获准的测试 UA。
直连、代理和跟随重定向均使用同一值，默认仍为 `emby-proxy-verification/1.0`。

该工具同时核对客户端收到的重定向策略，以及直连和代理路径的起播、拖动、
末尾各 64 KiB 内容和 HEAD。名单外的重定向以无认证头的请求读取 CDN；
名单内的重定向必须已由代理跟随。`--follow-domains` 可接多个域名，
不带域名表示全部直传。旧配置可继续使用 `--passthrough-domain` 校验。
`--origin` 为必填项，必须与待测代理配置的回源一致；它只改变校验器的直连入口，
不会修改代理回源配置。

GitHub Actions 对 main 推送和 PR 自动验证并打包静态 Linux x86_64 二进制。
推送 `v*` 标签会发布带 SHA256 校验文件的 GitHub Release。
部署配置、服务器清单与部署记录应放在独立的私有部署仓库中。
本仓库只维护代理程序、示例配置、测试和构建。

首次部署的测试与审查证据见 [docs/reviews.md](docs/reviews.md)。
