"""Unit tests for mcp_operations: classifying a request body's JSON-RPC
messages so the audit log records MCP operations, not HTTP requests.
"""

from __future__ import annotations

import pytest

from atlas_search_mcp_bridge.app import mcp_operations


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            (
                b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call",'
                b' "params": {"name": "search", "arguments": {"q": "secret"}}}'
            ),
            [{"mcp_method": "tools/call", "tool": "search"}],
        ),
        (
            b'{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}',
            [{"mcp_method": "initialize"}],
        ),
        (
            b'{"jsonrpc": "2.0", "method": "notifications/initialized"}',
            [{"mcp_method": "notifications/initialized"}],
        ),
        (
            b'{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}',
            [{"mcp_method": "tools/list"}],
        ),
        (b'{"jsonrpc": "2.0", "id": 3, "method": "ping"}', [{"mcp_method": "ping"}]),
    ],
    ids=["tools-call", "initialize", "initialized", "tools-list", "ping"],
)
def test_single_message_is_classified_by_method(
    body: bytes, expected: list[dict[str, str]]
) -> None:
    assert mcp_operations(body) == expected


def test_batch_yields_one_operation_per_message() -> None:
    body = (
        b'[{"jsonrpc": "2.0", "id": 1, "method": "tools/call",'
        b' "params": {"name": "search", "arguments": {}}},'
        b' {"jsonrpc": "2.0", "method": "notifications/initialized"},'
        b' {"jsonrpc": "2.0", "id": 2, "method": "tools/call",'
        b' "params": {"name": "aggregate"}}]'
    )
    assert mcp_operations(body) == [
        {"mcp_method": "tools/call", "tool": "search"},
        {"mcp_method": "notifications/initialized"},
        {"mcp_method": "tools/call", "tool": "aggregate"},
    ]


def test_tools_call_without_a_tool_name_has_no_tool_field() -> None:
    body = b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}'
    assert mcp_operations(body) == [{"mcp_method": "tools/call"}]


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"{}",
        b"[]",
        b"42",
        b'"tools/call"',
        b'{"jsonrpc": "2.0", "method": 7}',
        # A JSON-RPC response (no method) is not an operation we can name.
        b'{"jsonrpc": "2.0", "id": 1, "result": {}}',
    ],
    ids=[
        "empty",
        "not-json",
        "not-utf8",
        "no-method",
        "empty-batch",
        "number",
        "string",
        "non-string-method",
        "response",
    ],
)
def test_unclassifiable_body_is_one_unknown_operation(body: bytes) -> None:
    assert mcp_operations(body) == [{"mcp_method": "unknown"}]


def test_unclassifiable_batch_entry_is_unknown() -> None:
    body = b'[{"jsonrpc": "2.0", "id": 1, "method": "ping"}, 5]'
    assert mcp_operations(body) == [{"mcp_method": "ping"}, {"mcp_method": "unknown"}]


def test_arguments_are_never_returned() -> None:
    body = (
        b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call",'
        b' "params": {"name": "search", "arguments": {"q": "secret-term"}}}'
    )
    assert "secret-term" not in repr(mcp_operations(body))
