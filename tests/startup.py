#!/usr/bin/env python3
"""Missing configuration fails before creating runtime resources or listening."""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class JsonCheckCase:
    overlay: str
    playback_auth_enabled: bool


def main() -> None:
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="emby-startup-") as temporary:
        directory = Path(temporary)
        config = directory / "proxy.toml"
        control = directory / "control.sock"
        logs = directory / "logs"
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port: int = reserve.getsockname()[1]
        settings = f'listen="127.0.0.1:{port}"\nlog_directory="{logs}"\ncontrol_socket="{control}"\n'

        def rejected(arguments: Sequence[str], message: str) -> None:
            result = subprocess.run(
                [str(binary), *arguments],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=5,
            )
            assert result.returncode != 0, result.stdout
            assert message in result.stderr, result.stderr
            assert "private-marker" not in result.stderr, "configuration contents leaked"
            assert not logs.exists() and not control.exists()
            with socket.socket() as check:
                check.bind(("127.0.0.1", port))

        for command in ([], ["--check-config"]):
            rejected(["--config", str(config), *command], "configuration file")
            # Do not touch an operator's configuration if this machine has one.
            if not Path("/etc/emby-proxy/proxy.toml").exists():
                rejected(command, "configuration file")

        for contents in [
            "",
            "# configure before starting",
            settings,
            settings + 'default_upstream=""\n',
            settings + 'default_upstream="   "\n',
            settings + '[routes]\n"proxy.example.com"="https://origin.example.com"\n',
            Path(__file__).resolve().parents[1].joinpath("examples/proxy.toml").read_text(),
        ]:
            config.write_text(contents)
            for command in ([], ["--check-config"]):
                rejected(
                    ["--config", str(config), *command],
                    "missing required configuration: default_upstream",
                )

        config.write_text(settings + 'default_upstream="https://example.com/?token=private-marker"\ninvalid=[\n')
        rejected(["--config", str(config)], "invalid configuration")
        config.write_text(settings + 'default_upstream="https://origin.example.com"\n')
        checked = subprocess.run(
            [str(binary), "--config", str(config), "--check-config"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert checked.returncode == 0, checked.stderr
        assert not logs.exists() and not control.exists()
        json_cases = [
            JsonCheckCase("", False),
            JsonCheckCase('playback_auth_url="" # off\n', False),
            JsonCheckCase("playback_auth_url = '   '\n", False),
            JsonCheckCase('playback_auth_url="https://auth.example.com/check"\n', True),
        ]
        for case in json_cases:
            config.write_text(settings + 'default_upstream="https://origin.example.com"\n' + case.overlay)
            checked = subprocess.run(
                [str(binary), "--config", str(config), "--check-config-json"],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            assert json.loads(checked.stdout) == {
                "valid": True,
                "http_enabled": True,
                "playback_auth_enabled": case.playback_auth_enabled,
                "tls_enabled": False,
                "tls_strict_hosts_enabled": False,
                "tls_http2_enabled": False,
                "client_ip_forwarding_enabled": False,
            }
            assert not logs.exists() and not control.exists()
        for flag in ("--help", "--version"):
            assert subprocess.run([str(binary), flag], capture_output=True, timeout=5).returncode == 0
    print(
        "PASS: required configuration/upstream, startup diagnostics, no runtime side effects, redacted parse errors"
    )


if __name__ == "__main__":
    main()
