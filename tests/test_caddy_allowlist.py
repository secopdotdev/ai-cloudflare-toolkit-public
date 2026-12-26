# ruff: noqa: ANN001, ANN201
# pyright: basic
"""The Caddy allowlist snippet: filters on the connecting address, and loads.

The `caddy validate` / request tests run only with a Caddy binary (`CADDY_BIN`, or `caddy`
on PATH).
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

_SNIPPET = (
    Path(__file__).resolve().parents[1]
    / "templates" / "caddy" / "snippets" / "cloudflare-allowlist.caddy"
)
_CADDY = os.environ.get("CADDY_BIN") or shutil.which("caddy")
_needs_caddy = pytest.mark.skipif(not _CADDY, reason="no caddy binary (set CADDY_BIN)")


def test_matches_on_the_connecting_address() -> None:
    directives = [ln.strip() for ln in _SNIPPET.read_text().splitlines()]
    matcher = next(ln for ln in directives if ln.startswith("@not_cloudflare "))
    assert matcher.split() == [
        "@not_cloudflare", "not", "remote_ip", "{$CLOUDFLARE_IP_RANGES}", "{$EXTRA_ALLOWED_IP}",
    ]  # fmt: skip


def _config(tmp_path: Path, port: int) -> Path:
    config = tmp_path / "Caddyfile"
    config.write_text(
        "{\n    admin off\n    persist_config off\n}\n"
        f"import {_SNIPPET}\n"
        f"http://127.0.0.1:{port} {{\n"
        "    bind 127.0.0.1\n"
        "    import cloudflare-allowlist\n"
        "    handle {\n        respond \"ok\" 200\n    }\n"
        "}\n"
    )
    return config


def _env(tmp_path: Path, extra: dict[str, str]) -> dict[str, str]:
    return {"HOME": str(tmp_path), "PATH": os.defpath, **extra}


@_needs_caddy
@pytest.mark.parametrize(
    "extra",
    [{"CLOUDFLARE_IP_RANGES": "192.0.2.0/24 2001:db8::/32", "EXTRA_ALLOWED_IP": "203.0.113.7"}, {}],
    ids=["set", "unset"],
)
def test_caddy_validate_loads_it(extra, tmp_path: Path) -> None:
    config = _config(tmp_path, 8080)
    proc = subprocess.run(  # noqa: S603
        [str(_CADDY), "validate", "--config", str(config), "--adapter", "caddyfile"],
        env=_env(tmp_path, extra),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


@_needs_caddy
@pytest.mark.parametrize(
    ("extra", "status"),
    [
        ({"CLOUDFLARE_IP_RANGES": "127.0.0.0/8 2001:db8::/32"}, 200),
        ({"CLOUDFLARE_IP_RANGES": "192.0.2.0/24"}, 403),
        ({"CLOUDFLARE_IP_RANGES": "192.0.2.0/24", "EXTRA_ALLOWED_IP": "127.0.0.1"}, 200),
        ({}, 403),
    ],
    ids=["in-range", "out-of-range", "extra-ip", "unset-blocks-all"],
)
def test_caddy_allows_only_the_listed_peers(extra, status, tmp_path: Path) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = _config(tmp_path, port)
    server = subprocess.Popen(  # noqa: S603
        [str(_CADDY), "run", "--config", str(config), "--adapter", "caddyfile"],
        env=_env(tmp_path, extra),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # A forged X-Forwarded-For must not matter: the peer address decides.
        req = urllib.request.Request(  # noqa: S310
            f"http://127.0.0.1:{port}/", headers={"X-Forwarded-For": "192.0.2.1"}
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 30
        while True:
            try:
                with opener.open(req, timeout=5) as resp:
                    got = resp.status
                break
            except urllib.error.HTTPError as exc:
                got = exc.code
                break
            except OSError:
                assert server.poll() is None, "caddy exited"
                assert time.monotonic() < deadline, "caddy did not start"
                time.sleep(0.05)
        assert got == status
    finally:
        server.terminate()
        server.wait(timeout=30)
