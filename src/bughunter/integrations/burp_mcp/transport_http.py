"""Streamable HTTP client transport (PLAN §S3.3) — the ONLY module of the package that
imports ``httpx``.

* every message is a POST to EXACTLY the configured URL (a literal loopback address,
  re-checked here); never a GET stream, never another URL, never a second send;
* ``follow_redirects=False`` + ``trust_env=False`` (no proxy variables, no ``.netrc``): a
  3xx/4xx/5xx is :class:`BurpUnavailable`, nothing is re-sent;
* the body is read as a RAW stream (``Accept-Encoding: identity``; any other
  ``Content-Encoding`` is refused — no decompression bomb) under ``max_response_bytes``
  (a lying ``Content-Length`` included) and a wall-clock deadline;
* ``text/event-stream`` replies: ``data:`` lines joined per event, notifications and
  server->client requests ignored, until the response with the expected id; same cumulative
  cap;
* ``Mcp-Session-Id`` captured from the ``initialize`` reply and echoed verbatim (never
  logged); ``MCP-Protocol-Version`` sent once negotiated;
* ``User-Agent`` = the resolved User-Agent passed to the constructor (PLAN §S9.7), on every
  request — never a built-in constant.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator, Mapping
from typing import Any

import httpx

from .config import BurpLimits, check_loopback_url
from .errors import BurpProtocolError, BurpUnavailable
from .jsonrpc import SUPPORTED_PROTOCOL_VERSIONS, decode_message, encode_message, is_response

__all__ = ["StreamableHttpTransport"]

_ACCEPT = "application/json, text/event-stream"
_SESSION_ID = re.compile(r"[\x21-\x7e]{1,256}")  # MCP: visible ASCII only
_monotonic = time.monotonic  # seam for deadline tests


def _media_type(response: httpx.Response) -> str:
    value: str = response.headers.get("content-type", "")
    return value.split(";", 1)[0].strip().lower()


class StreamableHttpTransport:
    def __init__(
        self, url: str, *, limits: BurpLimits, user_agent: str,
        client: httpx.Client | None = None,
    ) -> None:
        self._url = check_loopback_url(url)
        self._limits = limits
        # The RESOLVED User-Agent (PLAN §S9.7(2)), set on EVERY request below, an injected
        # client included: no constant identity on the wire.
        self._user_agent = user_agent
        if client is None:
            client = httpx.Client(
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(limits.call_timeout_s, connect=limits.connect_timeout_s),
            )
        elif client.follow_redirects or client.trust_env:
            raise ValueError("Burp MCP HTTP client must have follow_redirects=False and "
                             "trust_env=False")
        self._client = client
        self._session_id: str | None = None
        self._protocol_version: str | None = None
        self._closed = False

    # ------------------------------------------------------------------ public

    def request(self, message: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        req_id = message.get("id")
        with self._post(message, timeout_s) as (response, chunks):
            if response.status_code != 200:
                raise BurpUnavailable(f"Burp MCP HTTP status {response.status_code}")
            media = _media_type(response)
            if media == "application/json":
                reply = decode_message(b"".join(chunks), max_bytes=self._limits.max_response_bytes)
                if not is_response(reply):
                    raise BurpProtocolError("Burp MCP sent no response to the request")
            elif media == "text/event-stream":
                reply = self._sse_response(chunks, req_id)
            else:
                raise BurpProtocolError("Burp MCP reply has an unexpected content type")
            if message.get("method") == "initialize":
                self._capture_session(response, reply)
            return reply

    def notify(self, message: dict[str, Any]) -> None:
        with self._post(message, float(self._limits.call_timeout_s)) as (response, chunks):
            if response.status_code not in (200, 202, 204):
                raise BurpUnavailable(f"Burp MCP HTTP status {response.status_code}")
            for _ in chunks:  # drained under the cap, never parsed
                pass

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.close()

    # ------------------------------------------------------------------ internals

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": _ACCEPT,
            "Accept-Encoding": "identity",
            "User-Agent": self._user_agent,
        }
        if self._session_id is not None:
            headers["Mcp-Session-Id"] = self._session_id
        if self._protocol_version is not None:
            headers["MCP-Protocol-Version"] = self._protocol_version
        return headers

    def _post(self, message: Mapping[str, Any], timeout_s: float) -> _Exchange:
        if self._closed:
            raise BurpUnavailable("Burp MCP transport is closed")
        self._client.cookies.clear()  # nothing server-set is ever echoed but the session id
        request = self._client.build_request(
            "POST", self._url, content=encode_message(message), headers=self._headers(),
            timeout=httpx.Timeout(timeout_s, connect=self._limits.connect_timeout_s),
        )
        return _Exchange(self._client, request, self._limits.max_response_bytes, timeout_s)

    def _capture_session(self, response: httpx.Response, reply: Mapping[str, Any]) -> None:
        session = response.headers.get("mcp-session-id")
        if session is not None:
            if _SESSION_ID.fullmatch(session) is None:
                raise BurpProtocolError("Burp MCP session id is malformed")
            self._session_id = session
        result = reply.get("result")
        version = result.get("protocolVersion") if isinstance(result, dict) else None
        if isinstance(version, str) and version in SUPPORTED_PROTOCOL_VERSIONS:
            self._protocol_version = version

    def _sse_response(self, chunks: Iterator[bytes], req_id: Any) -> dict[str, Any]:
        cap = self._limits.max_response_bytes
        for data in _sse_data(chunks):
            msg = decode_message(data, max_bytes=cap)
            if not is_response(msg):
                continue  # notification / server->client request: ignored
            if msg.get("id") != req_id or isinstance(msg.get("id"), bool):
                raise BurpProtocolError("Burp MCP response has an unexpected id")
            return msg
        raise BurpUnavailable("Burp MCP event stream ended without a response")


class _Exchange:
    """One POST: context manager yielding ``(response, bounded raw chunk iterator)``."""

    def __init__(self, client: httpx.Client, request: httpx.Request, cap: int,
                 timeout_s: float) -> None:
        self._client = client
        self._request = request
        self._cap = cap
        self._deadline = _monotonic() + timeout_s
        self._response: httpx.Response | None = None

    def __enter__(self) -> tuple[httpx.Response, Iterator[bytes]]:
        try:
            response = self._client.send(self._request, stream=True, follow_redirects=False)
        except (httpx.HTTPError, httpx.StreamError, httpx.InvalidURL, OSError) as exc:
            raise BurpUnavailable(
                f"Burp MCP HTTP request failed ({type(exc).__name__})") from None
        self._response = response
        try:
            encoding = response.headers.get("content-encoding", "identity").strip().lower()
            if encoding not in ("", "identity"):
                raise BurpProtocolError("Burp MCP reply uses a content encoding (refused)")
            length = response.headers.get("content-length")
            if length is not None and length.strip().isdigit() and int(length) > self._cap:
                raise BurpUnavailable(f"Burp MCP reply larger than {self._cap} bytes")
        except BaseException:
            response.close()
            raise
        return response, self._chunks(response)

    def _chunks(self, response: httpx.Response) -> Iterator[bytes]:
        total = 0
        try:
            for chunk in response.iter_raw():
                total += len(chunk)
                if total > self._cap:
                    raise BurpUnavailable(f"Burp MCP reply larger than {self._cap} bytes")
                if _monotonic() > self._deadline:
                    raise BurpUnavailable("Burp MCP reply timed out")
                yield chunk
        except (httpx.HTTPError, httpx.StreamError, OSError) as exc:
            raise BurpUnavailable(f"Burp MCP HTTP read failed ({type(exc).__name__})") from None

    def __exit__(self, *_exc: object) -> None:
        if self._response is not None:
            self._response.close()


_LINE_END = re.compile(rb"\r\n|\n|\r")


def _lines(chunks: Iterator[bytes]) -> Iterator[bytes]:
    """Split a byte stream on CRLF / LF / CR (SSE line terminators) in LINEAR time: every
    byte is searched once — ``scan`` remembers how far the pending partial line was already
    searched, so a long line fed in tiny chunks is never rescanned."""
    buf = bytearray()
    scan = 0  # bytes of ``buf`` already known to hold no usable terminator
    for chunk in chunks:
        buf += chunk
        start = 0
        while (m := _LINE_END.search(buf, max(start, scan))) is not None:
            if m.group() == b"\r" and m.end() == len(buf):
                scan = m.start()  # a CR at the edge: re-examine it once an LF may follow
                break
            yield bytes(buf[start:m.start()])
            start = m.end()
        else:
            scan = len(buf)
        del buf[:start]
        scan = max(scan - start, 0)
    if buf:
        yield bytes(buf.rstrip(b"\r"))


def _sse_data(chunks: Iterator[bytes]) -> Iterator[bytes]:
    """The ``data`` payload of each dispatched ``message`` event (incomplete tail dropped)."""
    data: list[bytes] = []
    event = b""
    for line in _lines(chunks):
        if not line:
            if data and event in (b"", b"message"):
                yield b"\n".join(data)
            data, event = [], b""
            continue
        if line.startswith(b":"):
            continue  # comment / keep-alive
        name, _, value = line.partition(b":")
        if value.startswith(b" "):
            value = value[1:]
        if name == b"data":
            data.append(value)
        elif name == b"event":
            event = value
