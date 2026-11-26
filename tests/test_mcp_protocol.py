"""MCP JSON-RPC framing + transport, over an in-memory/StringIO transport (no real client)."""

from __future__ import annotations

import io
import json

import pytest

from bughunter.mcp.protocol import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    JSONRPC_VERSION,
    PARSE_ERROR,
    InMemoryTransport,
    JsonRpcError,
    StdioTransport,
    parse_request,
)


def test_parse_request_accepts_a_valid_envelope() -> None:
    req = parse_request({"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {}})
    assert req.method == "ping" and req.id == 7 and not req.is_notification


def test_parse_request_treats_missing_id_as_notification() -> None:
    req = parse_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert req.is_notification


@pytest.mark.parametrize(
    "obj,code",
    [
        ({"id": 1, "method": "ping"}, INVALID_REQUEST),  # no jsonrpc
        ({"jsonrpc": "1.0", "method": "ping"}, INVALID_REQUEST),  # wrong version
        ({"jsonrpc": "2.0"}, INVALID_REQUEST),  # no method
        ({"jsonrpc": "2.0", "method": "ping", "params": 3}, INVALID_PARAMS),  # params not obj
    ],
)
def test_parse_request_rejects_bad_envelopes(obj: dict[str, object], code: int) -> None:
    with pytest.raises(JsonRpcError) as exc:
        parse_request(obj)
    assert exc.value.code == code


def test_inmemory_transport_roundtrip() -> None:
    t = InMemoryTransport([{"a": 1}])
    assert t.read_message() == {"a": 1}
    assert t.read_message() is None  # drained
    t.write_message({"b": 2})
    assert t.sent == [{"b": 2}]


def test_stdio_transport_reads_skips_blanks_and_hits_eof() -> None:
    stdin = io.StringIO('\n  \n{"jsonrpc":"2.0","method":"ping"}\n')
    stdout = io.StringIO()
    t = StdioTransport(stdin=stdin, stdout=stdout)
    assert t.read_message() == {"jsonrpc": "2.0", "method": "ping"}
    assert t.read_message() is None  # EOF


def test_stdio_transport_writes_one_json_line() -> None:
    stdout = io.StringIO()
    t = StdioTransport(stdin=io.StringIO(), stdout=stdout)
    t.write_message({"jsonrpc": "2.0", "id": 1, "result": {}})
    line = stdout.getvalue()
    assert line.endswith("\n") and json.loads(line)["id"] == 1


def test_stdio_transport_non_object_message_is_invalid_request() -> None:
    t = StdioTransport(stdin=io.StringIO("[1,2,3]\n"), stdout=io.StringIO())
    with pytest.raises(JsonRpcError) as exc:
        t.read_message()
    assert exc.value.code == INVALID_REQUEST


def test_jsonrpc_version_constant() -> None:
    assert JSONRPC_VERSION == "2.0"
    # PARSE_ERROR is the JSON-RPC standard code; used by the serve loop for bad input.
    assert PARSE_ERROR == -32700
