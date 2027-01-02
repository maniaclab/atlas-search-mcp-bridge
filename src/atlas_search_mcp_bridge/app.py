"""FastAPI application: a single auth-translating reverse-proxy route plus
health probes.

Per request: verify the inbound AF Broker Identity Token, redeem a krb5
ticket for its subject at the broker, and forward the request body/headers
to ``settings.target_url`` via ``curl --negotiate`` authenticated with that
ticket. The body is forwarded byte-for-byte — see proxy_call.py's
docstring for why transparent byte-level forwarding was chosen — and is only
read as JSON-RPC to label the audit log (see ``mcp_operations``). Authorization
is a prerequisite the af-mcp-platform aggregator has already enforced before
this service ever sees a call; a valid token proves the call genuinely came
from the broker, and this service applies no capability logic of its own.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import time
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

import httpx2
import structlog
from af_credentials.proxy import (
    ProxyClient,
    ProxyNotAvailableError,
    ProxyRedeemError,
)
from af_credentials.verifier import BrokerTokenVerifier
from fastapi import FastAPI, HTTPException, Request, Response, status

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

from atlas_search_mcp_bridge.config import Settings, get_settings
from atlas_search_mcp_bridge.logging import configure_logging
from atlas_search_mcp_bridge.observability import (
    RequestLogMiddleware,
    forward_request_id_to_redeem,
)
from atlas_search_mcp_bridge.proxy_call import (
    UpstreamCallError,
    UpstreamTimeoutError,
    call_upstream,
)

logger = structlog.get_logger(__name__)


def _extract_bearer(request: Request) -> str:
    """Return the bearer token from the request's Authorization header.

    Raises:
        HTTPException: 401 if the header is missing or not a Bearer scheme.
    """
    auth = request.headers.get("authorization", "") or ""
    if not auth.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer token in Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return auth[len("bearer ") :].strip()


def _elapsed_ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 1)


# Successful requests are audited only for these methods: a tool call is the
# operation itself, and a body we can't classify might be one. The rest
# (initialize, notifications, ping, tools/list) is protocol plumbing that the
# http.request access line already records.
_AUDITED_METHODS = frozenset({"tools/call", "unknown"})


def _mcp_operation(message: Any) -> dict[str, str]:
    if not isinstance(message, dict) or not isinstance(message.get("method"), str):
        return {"mcp_method": "unknown"}
    operation = {"mcp_method": message["method"]}
    params = message.get("params")
    if message["method"] == "tools/call" and isinstance(params, dict):
        name = params.get("name")
        if isinstance(name, str):
            operation["tool"] = name
    return operation


def mcp_operations(body: bytes) -> list[dict[str, str]]:
    """Name the MCP operations in a request body, one per JSON-RPC message.

    Each operation has ``mcp_method`` and, for ``tools/call``, ``tool``
    (``params.name``). ``params.arguments`` is never returned: it may carry
    search terms. A batch gives one operation per message. A body that is
    not JSON-RPC (including an empty body or an empty batch) gives a single
    ``{"mcp_method": "unknown"}``, as does a message without a string
    ``method`` (e.g. a JSON-RPC response).
    """
    try:
        payload = json.loads(body)
    except ValueError:
        return [{"mcp_method": "unknown"}]
    if isinstance(payload, list) and payload:
        return [_mcp_operation(message) for message in payload]
    return [_mcp_operation(payload)]


def _audit(operations: list[dict[str, str]], **fields: Any) -> None:
    """Write one ``audit`` line per operation."""
    for operation in operations:
        logger.info("audit", **fields, **operation)


async def _proxy_request(request: Request, full_path: str) -> Response:  # noqa: ARG001
    # `full_path` must be named exactly this to bind to the route's
    # `/{full_path:path}` template (FastAPI matches path params by function
    # parameter name) -- unused otherwise, since this is a fixed-target
    # proxy: the inbound path is not itself interpreted.
    settings: Settings = request.app.state.settings
    verifier: BrokerTokenVerifier = request.app.state.verifier
    proxy_client: ProxyClient = request.app.state.proxy_client
    started = time.perf_counter()

    token = _extract_bearer(request)
    body = await request.body()
    operations = mcp_operations(body)

    claims = await verifier.verify(token)
    if claims is None:
        _audit(
            operations,
            outcome="error",
            reason="invalid_token",
            duration_ms=_elapsed_ms(started),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired AF Broker Identity Token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        # TicketHandle is a plain (sync) context manager -- see
        # af_credentials.proxy.TicketHandle -- mirroring ami-mcp's own
        # `with await self._proxy_client.proxy_file(bearer) as handle:` usage.
        with await proxy_client.ticket_file(token) as handle:
            try:
                upstream = await asyncio.to_thread(
                    call_upstream,
                    method=request.method,
                    body=body,
                    headers=dict(request.headers),
                    target_url=settings.target_url,
                    ccache_path=handle.path,
                    timeout=settings.curl_timeout_seconds,
                    curl_bin=settings.curl_bin,
                )
            except UpstreamTimeoutError as exc:
                _audit(
                    operations,
                    outcome="error",
                    duration_ms=_elapsed_ms(started),
                    reason="upstream_timeout",
                    subject=claims.sub,
                    # Same text the caller gets in the HTTPException detail
                    # below -- not a new exposure, just also captured
                    # server-side so `kubectl logs` alone can diagnose a
                    # failure without reproducing it live.
                    exc_detail=str(exc),
                )
                raise HTTPException(
                    status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                    detail=str(exc),
                ) from exc
            except UpstreamCallError as exc:
                _audit(
                    operations,
                    outcome="error",
                    duration_ms=_elapsed_ms(started),
                    reason="upstream_call_failed",
                    subject=claims.sub,
                    exc_detail=str(exc),
                )
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=str(exc),
                ) from exc
    except ProxyNotAvailableError as exc:
        _audit(
            operations,
            outcome="error",
            duration_ms=_elapsed_ms(started),
            reason="no_krb5_ticket",
            subject=claims.sub,
            exc_detail=exc.detail,
        )
        # 401, not 404: this response goes back over the MCP streamable-HTTP
        # transport, which treats a 404 to a POST as "session terminated"
        # (mcp.client.streamable_http._handle_post_request) and replaces it
        # with a generic JSON-RPC error, discarding exc.detail entirely. A
        # 401 raises a normal httpx.HTTPStatusError instead, and it's also
        # the more accurate status: the bridge genuinely could not
        # authenticate to the upstream (no usable Kerberos ticket).
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.detail,
            headers={"WWW-Authenticate": "Negotiate"},
        ) from exc
    except ProxyRedeemError as exc:
        _audit(
            operations,
            outcome="error",
            duration_ms=_elapsed_ms(started),
            reason="redeem_failed",
            subject=claims.sub,
            exc_detail=exc.detail,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=exc.detail,
        ) from exc

    _audit(
        [op for op in operations if op["mcp_method"] in _AUDITED_METHODS],
        outcome="success",
        duration_ms=_elapsed_ms(started),
        subject=claims.sub,
        status_code=upstream.status_code,
    )
    return Response(
        content=upstream.body,
        status_code=upstream.status_code,
        media_type=upstream.content_type,
    )


async def _readyz(request: Request) -> Response:
    """Ready only when curl is executable and the broker JWKS is fetchable.

    Deliberately does NOT probe the real CERN OpenSearch target — a
    CERN-side outage must not flap this pod's readiness (same rationale as
    krb5-token-service's readyz not checking KDC reachability).
    """
    settings: Settings = request.app.state.settings
    verifier: BrokerTokenVerifier = request.app.state.verifier
    problems: list[str] = []
    if shutil.which(settings.curl_bin) is None:
        problems.append(f"curl binary not found or not executable: {settings.curl_bin}")
    # ensure_keys() fetches only until the verifier holds keys; afterwards the
    # probe is served from its cache, so it costs no JWKS fetch (and a broker
    # outage does not flap readiness).
    if not await verifier.ensure_keys():
        problems.append(f"broker JWKS endpoint unreachable: {settings.broker_jwks_url}")

    if problems:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="; ".join(problems),
        )
    return Response(content='{"status": "ready"}', media_type="application/json")


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    try:
        yield
    finally:
        await application.state.http_client.aclose()


def create_app(
    settings: Settings | None = None,
    *,
    broker_transport: httpx2.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Build the application; tests pass explicit Settings, production uses env.

    *broker_transport* replaces the network transport of the one HTTP client
    every broker call (JWKS, readiness, ticket redemption) goes through, so
    tests can stand in for the broker.
    """
    if settings is None:
        settings = get_settings()
    configure_logging(settings.log_level)

    application = FastAPI(
        title="atlas-search-mcp-bridge",
        description=(
            "Auth-translation reverse proxy: AF Broker Identity Token in, "
            "Kerberos SPNEGO Negotiate out, for CERN's ATLAS OpenSearch MCP endpoint"
        ),
        version="0.2.1",
        lifespan=_lifespan,
    )
    application.state.settings = settings
    # Shared across the verifier and the proxy client -- one client, one
    # place for tests to redirect both at once via httpx2.MockTransport (see
    # tests/test_app.py). The hook sends the inbound request's id on the
    # ticket redeem call so the broker's redeem lines join to this request.
    application.state.http_client = httpx2.AsyncClient(
        transport=broker_transport,
        event_hooks={"request": [forward_request_id_to_redeem]},
    )
    application.state.verifier = BrokerTokenVerifier(
        settings.broker_jwks_url,
        settings.broker_issuer,
        settings.expected_audience,
        http_client=application.state.http_client,
    )
    application.state.proxy_client = ProxyClient(
        settings.broker_url, kind="krb5", http_client=application.state.http_client
    )

    application.add_middleware(RequestLogMiddleware)

    application.add_api_route("/healthz", lambda: {"status": "ok"}, methods=["GET"])
    application.add_api_route("/readyz", _readyz, methods=["GET"])
    # Catch-all: this bridge is a transparent proxy for exactly one upstream
    # target (settings.target_url) — the inbound path is whatever
    # `atlas_search_service.url` in services.yaml points the aggregator at,
    # and is not otherwise interpreted.
    application.add_api_route(
        "/{full_path:path}",
        _proxy_request,
        methods=["GET", "POST", "DELETE"],
    )
    return application


app = create_app()
