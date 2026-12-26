# ruff: noqa: ANN001, ANN201, ANN202
# pyright: basic
"""429/5xx retry with exponential backoff in `_http`, with `urlopen` and `sleep` faked."""
from __future__ import annotations

import io
import urllib.error
from email.message import Message
from unittest.mock import patch

import pytest

from cloudflare_toolkit import _http

_CALLS = {
    "get": lambda: _http.api_get("t", "/x"),
    "post": lambda: _http.api_post("t", "/x", {}),
    "patch": lambda: _http.api_patch("t", "/x", {}),
    "put": lambda: _http.api_put("t", "/x", {}),
    "graphql": lambda: _http.api_graphql("t", "query", {}),
    "delete": lambda: _http.api_delete("t", "/x"),
}


def _run(verb: str, codes: list[int]):
    """Fail with each of *codes* in turn, then answer. Returns (result or error, sends, sleeps)."""
    pending = list(codes)
    sends: list[object] = []
    sleeps: list[float] = []

    def urlopen(req, timeout=None):
        sends.append(req)
        if pending:
            raise urllib.error.HTTPError(req.full_url, pending.pop(0), "no", Message(), None)
        return io.BytesIO(b'{"success": true}')

    with patch("urllib.request.urlopen", urlopen), patch.object(_http.time, "sleep", sleeps.append):
        try:
            result: object = _CALLS[verb]()
        except urllib.error.HTTPError as exc:
            result = exc.code
    return result, len(sends), sleeps


@pytest.mark.parametrize("code", [429, 500, 502, 503, 504])
@pytest.mark.parametrize("verb", ["get", "patch", "put", "graphql"])
def test_transient_errors_back_off_exponentially(verb, code):
    assert _run(verb, [code] * 3) == ({"success": True}, 4, [5, 10, 20])


@pytest.mark.parametrize("verb", ["get", "post", "patch", "put", "graphql"])
def test_retries_are_bounded(verb):
    assert _run(verb, [429] * 9) == (429, 4, [5, 10, 20])


def test_post_retries_a_server_error_only_once():
    """A create that answered 5xx may have happened, so it is not sent over and over."""
    assert _run("post", [502] * 9) == (502, 2, [5])


@pytest.mark.parametrize(("verb", "code"), [("get", 403), ("post", 400), ("delete", 429)])
def test_no_retry(verb, code):
    assert _run(verb, [code]) == (code, 1, [])
