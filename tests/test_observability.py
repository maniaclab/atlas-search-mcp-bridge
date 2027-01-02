"""Observability contract: request id (L1), JSON logs (L2), probe noise (L3),
and a cached broker JWKS (U7), exercised through the real app with a stub broker.
"""

from __future__ import annotations

import io
import json
import logging
import logging.config
from typing import TYPE_CHECKING, Any

import httpx
import httpx2
import pytest
import uvicorn.config

from atlas_search_mcp_bridge.app import create_app
from atlas_search_mcp_bridge.logging import configure_logging
from tests.test_app import _redeem_body

if TYPE_CHECKING:
    from collections.abc import Callable

    from atlas_search_mcp_bridge.config import Settings
    from tests.conftest import FakeCurl


class StubBroker:
    """Stands in for the broker and records every request it receives."""

    def __init__(self, jwks: list[dict[str, Any]]) -> None:
        self.jwks = jwks
        self.requests: list[httpx2.Request] = []
        self.jwks_up = True
        self.redeem_status = 200

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if request.url.path.endswith("/.well-known/jwks.json"):
            if not self.jwks_up:
                return httpx2.Response(503)
            return httpx2.Response(200, json={"keys": self.jwks})
        if request.url.path.endswith("/v1/credentials/krb5/redeem"):
            return httpx2.Response(
                self.redeem_status,
                json=_redeem_body(status_code=self.redeem_status),
            )
        return httpx2.Response(404)

    def fetches(self, suffix: str) -> list[httpx2.Request]:
        return [r for r in self.requests if r.url.path.endswith(suffix)]


@pytest.fixture
def broker(jwks: list[dict[str, Any]]) -> StubBroker:
    return StubBroker(jwks)


@pytest.fixture
def log_stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
async def client(
    settings: Settings,
    broker: StubBroker,
    fake_curl: FakeCurl,
    log_stream: io.StringIO,
) -> httpx.AsyncClient:
    settings.curl_bin = str(fake_curl.path)
    app = create_app(settings, broker_transport=httpx2.MockTransport(broker))
    # Redirect the JSON log lines from stdout so each test reads only its own.
    configure_logging(settings.log_level, stream=log_stream)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        yield client


def _log_lines(stream: io.StringIO) -> list[dict[str, Any]]:
    """Every log line written so far, each of which must be a JSON object."""
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


_TOOLS_CALL = (
    b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call",'
    b' "params": {"name": "search", "arguments": {"query": "secret-term"}}}'
)


async def _call(
    client: httpx.AsyncClient,
    token: str,
    content: bytes = _TOOLS_CALL,
    **headers: str,
) -> httpx.Response:
    return await client.post(
        "/mcp",
        content=content,
        headers={"Authorization": f"Bearer {token}", **headers},
    )


def _audit_lines(stream: io.StringIO) -> list[dict[str, Any]]:
    return [line for line in _log_lines(stream) if line["event"] == "audit"]


# L1 ----------------------------------------------------------------------


async def test_every_line_of_a_request_carries_the_brokers_request_id(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    response = await _call(client, make_token(), **{"X-Request-ID": "abc"})
    assert response.status_code == 200
    lines = _log_lines(log_stream)
    assert {line["event"] for line in lines} >= {"audit", "http.request"}
    assert [line["request_id"] for line in lines] == ["abc"] * len(lines)


async def test_a_request_id_is_generated_when_the_header_is_absent(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    await _call(client, make_token())
    ids = {line["request_id"] for line in _log_lines(log_stream)}
    assert len(ids) == 1
    assert ids != {""}


async def test_an_oversized_request_id_is_truncated_to_128_characters(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    await _call(client, make_token(), **{"X-Request-ID": "x" * 300})
    assert {line["request_id"] for line in _log_lines(log_stream)} == {"x" * 128}


async def test_redeem_call_carries_the_inbound_request_id(
    client: httpx.AsyncClient, make_token: Callable[..., str], broker: StubBroker
) -> None:
    await _call(client, make_token(), **{"X-Request-ID": "abc"})
    redeems = broker.fetches("/v1/credentials/krb5/redeem")
    assert [r.headers.get("x-request-id") for r in redeems] == ["abc"]


async def test_jwks_fetch_does_not_carry_a_request_id(
    client: httpx.AsyncClient, make_token: Callable[..., str], broker: StubBroker
) -> None:
    await _call(client, make_token(), **{"X-Request-ID": "abc"})
    jwks_requests = broker.fetches("/.well-known/jwks.json")
    assert [r.headers.get("x-request-id") for r in jwks_requests] == [None]


# L2 ----------------------------------------------------------------------


async def test_audit_line_has_the_standard_fields(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    await _call(client, make_token(sub="gstark"), **{"X-Request-ID": "abc"})
    (audit,) = [line for line in _log_lines(log_stream) if line["event"] == "audit"]
    assert audit["outcome"] == "success"
    assert audit["subject"] == "gstark"
    assert audit["duration_ms"] >= 0
    assert {"timestamp", "level", "logger", "request_id"} <= audit.keys()


async def test_uvicorn_lifecycle_lines_are_json(
    log_stream: io.StringIO,
) -> None:
    # uvicorn installs its own plain-text handlers before importing the app.
    logging.config.dictConfig(uvicorn.config.LOGGING_CONFIG)
    configure_logging("INFO", stream=log_stream)
    logging.getLogger("uvicorn.error").info("Started server process [1]")
    (line,) = _log_lines(log_stream)
    assert line["event"] == "Started server process [1]"
    assert line["level"] == "info"


# Audit per MCP operation (#14) ------------------------------------------


async def test_tools_call_is_audited_with_method_and_tool(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    response = await _call(client, make_token(sub="test-subject"))
    assert response.status_code == 200
    (audit,) = _audit_lines(log_stream)
    assert audit["outcome"] == "success"
    assert audit["subject"] == "test-subject"
    assert audit["status_code"] == 200
    assert (audit["mcp_method"], audit["tool"]) == ("tools/call", "search")


@pytest.mark.parametrize(
    "content",
    [
        b'{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}',
        b'{"jsonrpc": "2.0", "method": "notifications/initialized"}',
        b'{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}',
        b'{"jsonrpc": "2.0", "id": 3, "method": "ping"}',
    ],
    ids=["initialize", "initialized", "tools-list", "ping"],
)
async def test_protocol_plumbing_is_proxied_but_not_audited(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    fake_curl: FakeCurl,
    content: bytes,
) -> None:
    response = await _call(client, make_token(), content)
    assert response.status_code == 200
    assert response.json() == {"jsonrpc": "2.0", "result": {}}
    assert fake_curl.stdin_file.read_bytes() == content
    assert _audit_lines(log_stream) == []
    # The access line still records that the request happened.
    assert [line["event"] for line in _log_lines(log_stream)] == ["http.request"]


async def test_batch_is_audited_once_per_tools_call(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    content = (
        b'[{"jsonrpc": "2.0", "id": 1, "method": "tools/call",'
        b' "params": {"name": "search", "arguments": {}}},'
        b' {"jsonrpc": "2.0", "method": "notifications/initialized"},'
        b' {"jsonrpc": "2.0", "id": 2, "method": "tools/call",'
        b' "params": {"name": "aggregate", "arguments": {}}}]'
    )
    assert (await _call(client, make_token(), content)).status_code == 200
    audits = _audit_lines(log_stream)
    assert [(a["mcp_method"], a["tool"]) for a in audits] == [
        ("tools/call", "search"),
        ("tools/call", "aggregate"),
    ]
    assert {a["outcome"] for a in audits} == {"success"}


@pytest.mark.parametrize(
    "content",
    [b"not json", b'{"hello": "world"}'],
    ids=["not-json", "not-jsonrpc"],
)
async def test_unclassifiable_body_is_proxied_and_audited_as_unknown(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    fake_curl: FakeCurl,
    content: bytes,
) -> None:
    response = await _call(client, make_token(), content)
    assert response.status_code == 200
    assert fake_curl.stdin_file.read_bytes() == content
    (audit,) = _audit_lines(log_stream)
    assert audit["outcome"] == "success"
    assert audit["mcp_method"] == "unknown"
    assert "tool" not in audit


async def test_invalid_token_is_audited_with_the_operation(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    token = make_token(audience="some-other-service")
    content = b'{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}'
    assert (await _call(client, token, content)).status_code == 401
    (audit,) = _audit_lines(log_stream)
    assert (audit["outcome"], audit["reason"]) == ("error", "invalid_token")
    assert audit["mcp_method"] == "tools/list"


async def test_redeem_failure_is_audited_with_the_operation(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    broker: StubBroker,
) -> None:
    broker.redeem_status = 500
    content = b'{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}'
    assert (await _call(client, make_token(), content)).status_code == 502
    (audit,) = _audit_lines(log_stream)
    assert (audit["outcome"], audit["reason"]) == ("error", "redeem_failed")
    assert audit["mcp_method"] == "initialize"


async def test_no_krb5_ticket_is_audited_with_the_operation(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    broker: StubBroker,
) -> None:
    broker.redeem_status = 404
    assert (await _call(client, make_token())).status_code == 401
    (audit,) = _audit_lines(log_stream)
    assert (audit["outcome"], audit["reason"]) == ("error", "no_krb5_ticket")
    assert (audit["mcp_method"], audit["tool"]) == ("tools/call", "search")


async def test_upstream_timeout_is_audited_with_the_operation(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings.curl_timeout_seconds = 1
    monkeypatch.setenv("FAKE_CURL_SLEEP_SECONDS", "5")
    content = b'{"jsonrpc": "2.0", "method": "notifications/initialized"}'
    assert (await _call(client, make_token(), content)).status_code == 504
    (audit,) = _audit_lines(log_stream)
    assert (audit["outcome"], audit["reason"]) == ("error", "upstream_timeout")
    assert audit["mcp_method"] == "notifications/initialized"


async def test_upstream_call_failure_is_audited_with_the_operation(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_CURL_EXIT_CODE", "35")
    assert (await _call(client, make_token(), b"not json")).status_code == 502
    (audit,) = _audit_lines(log_stream)
    assert (audit["outcome"], audit["reason"]) == ("error", "upstream_call_failed")
    assert audit["mcp_method"] == "unknown"


async def test_tool_arguments_are_never_logged(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
    broker: StubBroker,
) -> None:
    await _call(client, make_token())
    broker.redeem_status = 500
    await _call(client, make_token())
    assert len(_audit_lines(log_stream)) == 2
    assert "secret-term" not in log_stream.getvalue()


# L3 ----------------------------------------------------------------------


async def test_successful_probes_write_no_access_line(
    client: httpx.AsyncClient,
    log_stream: io.StringIO,
) -> None:
    assert (await client.get("/healthz")).status_code == 200
    assert (await client.get("/readyz")).status_code == 200
    assert _log_lines(log_stream) == []


async def test_failing_probe_is_logged(
    client: httpx.AsyncClient,
    settings: Settings,
    log_stream: io.StringIO,
) -> None:
    settings.curl_bin = "/nonexistent/curl"
    assert (await client.get("/readyz")).status_code == 503
    (line,) = _log_lines(log_stream)
    assert (line["event"], line["path"], line["status"]) == (
        "http.request",
        "/readyz",
        503,
    )


async def test_proxied_request_keeps_its_access_line(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    log_stream: io.StringIO,
) -> None:
    await _call(client, make_token())
    (access,) = [
        line for line in _log_lines(log_stream) if line["event"] == "http.request"
    ]
    assert (access["method"], access["path"], access["status"]) == (
        "POST",
        "/mcp",
        200,
    )


# U7 ----------------------------------------------------------------------


async def test_jwks_is_fetched_once_for_many_authenticated_requests(
    client: httpx.AsyncClient, make_token: Callable[..., str], broker: StubBroker
) -> None:
    for _ in range(5):
        assert (await _call(client, make_token())).status_code == 200
    assert len(broker.fetches("/.well-known/jwks.json")) == 1


async def test_readiness_probes_do_not_fetch_the_jwks_again(
    client: httpx.AsyncClient, make_token: Callable[..., str], broker: StubBroker
) -> None:
    await _call(client, make_token())
    for _ in range(5):
        assert (await client.get("/readyz")).status_code == 200
    assert len(broker.fetches("/.well-known/jwks.json")) == 1


async def test_repeated_readiness_probes_fetch_the_jwks_once(
    client: httpx.AsyncClient, broker: StubBroker
) -> None:
    for _ in range(5):
        assert (await client.get("/readyz")).status_code == 200
    assert len(broker.fetches("/.well-known/jwks.json")) == 1


async def test_readiness_survives_a_broker_outage_once_keys_are_held(
    client: httpx.AsyncClient, make_token: Callable[..., str], broker: StubBroker
) -> None:
    await _call(client, make_token())
    broker.jwks_up = False
    assert (await client.get("/readyz")).status_code == 200
    assert (await _call(client, make_token())).status_code == 200


async def test_readiness_fails_when_no_keys_were_ever_loaded(
    client: httpx.AsyncClient, broker: StubBroker
) -> None:
    broker.jwks_up = False
    assert (await client.get("/readyz")).status_code == 503


async def test_readyz_reports_not_ready_when_ensure_keys_says_no_keys(
    settings: Settings,
    broker: StubBroker,
    fake_curl: FakeCurl,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Pins that readiness is decided through the verifier's public
    # ensure_keys(), not by reaching into its private key cache.
    settings.curl_bin = str(fake_curl.path)
    app = create_app(settings, broker_transport=httpx2.MockTransport(broker))

    async def no_keys() -> bool:
        return False

    monkeypatch.setattr(app.state.verifier, "ensure_keys", no_keys)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as probe_client:
        assert (await probe_client.get("/readyz")).status_code == 503


async def test_readyz_reports_ready_when_ensure_keys_says_keys_are_held(
    settings: Settings,
    broker: StubBroker,
    fake_curl: FakeCurl,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings.curl_bin = str(fake_curl.path)
    broker.jwks_up = False
    app = create_app(settings, broker_transport=httpx2.MockTransport(broker))

    async def keys_held() -> bool:
        return True

    monkeypatch.setattr(app.state.verifier, "ensure_keys", keys_held)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as probe_client:
        assert (await probe_client.get("/readyz")).status_code == 200
