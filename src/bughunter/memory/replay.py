"""The replayable proof of a finding (PLAN §RE1): typed, versioned, PURE data.

``Evidence.replay`` is OPTIONAL: ``None`` (every record written before RE1) serialises to no
key at all. A proof never holds a credential: an identity is a NAME, a JWT a derivation label.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

REPLAY_SCHEMA: Final = "bughunter/replay@1"
# The three signals the MODEL path may declare (== tools.finding_verifier's).
MODEL_KINDS: Final = frozenset(
    {"marker_raw_reflection", "boolean_differential", "timing_differential"}
)
PROBE_KINDS: Final = frozenset({
    "cross_user_read", "computed_marker", "markup_reflection", "sql_error", "sql_boolean",
    "sql_timing", "offsite_redirect", "file_equality", "operator_differential",
    "cors_reflection", "jwt_unverified",
})
# Replaying one of these writes server state: recorded, never replayed.
STATE_KINDS: Final = frozenset({"csrf_state_change", "sql_second_order"})
REASONS: Final = frozenset({
    "sensitive_value", "state_change", "request_not_recorded", "too_large",
})
Scalar = str | int | float | bool


def _opt_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


@dataclass(frozen=True)
class ReplayStep:
    """One request as it was SENT (scrubbed) + the compact reference of its response."""

    role: str
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str | None = None
    identity: str | None = None
    token: str | None = None
    ref: str = ""
    status: int | None = None
    length: int | None = None
    sha256: str = ""
    elapsed_ms: int | None = None  # timing kinds only

    def to_record(self) -> dict[str, Any]:
        """``role`` / ``method`` / ``url`` always; any other field only when set."""
        record: dict[str, Any] = {"role": self.role, "method": self.method, "url": self.url}
        optional: dict[str, Any] = {
            "headers": dict(self.headers), "identity": self.identity,
            "token": self.token, "ref": self.ref, "status": self.status,
            "length": self.length, "sha256": self.sha256, "elapsed_ms": self.elapsed_ms,
        }
        if self.body is not None:
            record["body"] = self.body
        return record | {k: v for k, v in optional.items() if v not in (None, "", {})}

    @classmethod
    def from_record(cls, r: Mapping[str, Any]) -> ReplayStep:
        body, identity, token = r.get("body"), r.get("identity"), r.get("token")
        return cls(
            role=str(r["role"]), method=str(r["method"]), url=str(r["url"]),
            headers={str(k): str(v) for k, v in dict(r.get("headers") or {}).items()},
            body=None if body is None else str(body),
            identity=None if identity is None else str(identity),
            token=None if token is None else str(token),
            ref=str(r.get("ref", "")), status=_opt_int(r.get("status")),
            length=_opt_int(r.get("length")), sha256=str(r.get("sha256", "")),
            elapsed_ms=_opt_int(r.get("elapsed_ms")),
        )


@dataclass(frozen=True)
class InjectedParam:
    name: str
    location: str  # query | form | json | header | path
    value: str

    def to_record(self) -> dict[str, Any]:
        return {"name": self.name, "location": self.location, "value": self.value}


@dataclass(frozen=True)
class ReplayProof:
    kind: str
    steps: tuple[ReplayStep, ...] = ()
    param: InjectedParam | None = None
    expect: Mapping[str, Scalar] = field(default_factory=dict)
    replayable: bool = True
    reason: str = ""

    def to_record(self) -> dict[str, Any]:
        return {
            "schema": REPLAY_SCHEMA, "kind": self.kind, "replayable": self.replayable,
            "reason": self.reason,
            "param": self.param.to_record() if self.param is not None else None,
            "expect": dict(self.expect),
            "steps": [s.to_record() for s in self.steps],
        }

    @classmethod
    def from_record(cls, record: object) -> ReplayProof | None:
        """TOLERANT: absent, unknown schema or malformed => ``None`` (never raises)."""
        if not isinstance(record, Mapping) or record.get("schema") != REPLAY_SCHEMA:
            return None
        try:
            p = record.get("param")
            return cls(
                kind=str(record["kind"]),
                steps=tuple(ReplayStep.from_record(r) for r in record["steps"]),
                param=None if p is None else InjectedParam(
                    str(p["name"]), str(p["location"]), str(p["value"])),
                expect={str(k): v for k, v in dict(record.get("expect") or {}).items()
                        if isinstance(v, str | int | float | bool)},
                replayable=record.get("replayable") is True,
                reason=str(record.get("reason", "")),
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            return None


def proven_param(replay: ReplayProof | None) -> str:
    """The param a MODEL finding was proven on, else ``""`` (probe titles keep their key)."""
    if replay is None or replay.kind not in MODEL_KINDS or replay.param is None:
        return ""
    return replay.param.name


def proven_location(replay: ReplayProof | None) -> str:
    """Where that param travels, else ``""``."""
    if replay is None or replay.param is None or not proven_param(replay):
        return ""
    return replay.param.location
