"""S2-0 — single-card golden, recorded through ``cli.main`` BEFORE any routing code (PLAN
§S2.8 I29, §S2.9).

Drives the REAL ``bughunter.cli.main([...])`` with ONE ``--model`` card and records, per
command, everything a phase→card routing could perturb:

* every provider request, at BOTH layers: the ``CompletionRequest`` handed to the provider
  (every field) and the HTTP request the real ``OpenAICompatibleProvider`` then POSTs to the
  card endpoint (URL + JSON body: ``model``, sampling fields, thinking switch, messages);
* how many times each per-command seam was built (provider per card id, ``make_counter``,
  ``config.build_guard``, ``HttpClient``, ``TrajectoryLogger``);
* every state file the command created, appended to or rewrote — ledgers
  (``endpoints``/``hypotheses``/``findings``), ``trajectories.jsonl`` (``model_id`` kept
  verbatim; ``run_id``/``ts``/``latency_ms`` normalised), ``surface.json``, raw evidence,
  and for the campaign ``campaign.json`` (whole file: no ``routing`` key), ``campaign.jsonl``,
  ``checkpoints.jsonl`` and the local report;
* stdout (the run headers ``model=<id> thinking=…`` must not move for a single card);
* the sha256 of each static prompt part replaced by a placeholder (see below), so an edit
  to AGENTS.md, a skill body, the manifest or a tool catalogue is still caught.

Scenarios (IDOR only, benign placeholder data, no payload anywhere):

1. standalone on ``notes.example``: ``recon`` (deterministic, no LLM) → ``surface`` →
   ``hunt`` (IDOR id_map: one cross-user read, one owner-only endpoint) → ``validate``;
2. a ``campaign run`` on ``shop.example`` through the three default gates
   (after_recon → before_hunt → before_report), each approved with ``--all`` and followed by
   ``campaign resume``, then ``campaign status``.

Seams (the ones the other CLI tests patch, nothing under ``src/`` is touched):
``cli.OpenAICompatibleProvider`` (a recorder around the REAL provider whose httpx client
uses a ``MockTransport`` LLM), ``cli.TrajectoryLogger`` (the real logger, only counted),
``cli.make_counter`` (word counter), ``cli.HttpClient``
(``MockTransport`` target), ``config.build_guard`` (real guard, fast rate),
``recon_pipeline.SubprocessRunner`` (only a fake ``katana``) and an autouse socket blocker.

Determinism without touching ``src/``: ``uuid.uuid4`` returns a counter (so id ties inside
one microsecond break in creation order and raw file names never collide); ledger /
campaign ids, run ids, ISO timestamps, latencies, raw evidence paths and the tmp roots are
replaced by placeholders numbered in order of first appearance; the large static prompt
parts (AGENTS.md, skill bodies, manifest, tool catalogue) are replaced by named
placeholders (exact-string substitution, so any byte around them still shows).

``shop.example/campaign_cards.jsonl`` (added by S2-3, PLAN §S2.5, covered by its own
tests) and ``shop.example/.campaign.lock`` are deliberately outside the golden (exact
paths relative to the state root); every other state file is in it.

Reuse (S2-2/S2-3, I29 (b)): :func:`record_golden` takes the global flags as a callable of
the card path, so a ``--routing`` file whose three phases lead to the same card can be
replayed against the very same golden: the flags are a ``<CARD_FLAGS>`` marker in argv
AND in stdout (hunt's ``next:`` hint echoes them back).

Regenerate ONLY on purpose (never in the gate):
``BUGHUNTER_REGEN_GOLDEN=1 uv run pytest tests/test_routing_single_card_golden.py``. With
the switch set the file is rewritten and the test fails on purpose; without it any
difference — or a missing golden — fails.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

import bughunter.orchestrator.recon_pipeline as recon_pipeline
from bughunter import cli, config
from bughunter.campaign import EXIT_CHECKPOINT, EXIT_DONE, CampaignStore
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.model_card import ModelCard
from bughunter.llm.provider import OpenAICompatibleProvider
from bughunter.llm.templates import get_template
from bughunter.orchestrator.context import (
    load_agents_md,
    load_manifest,
    load_skill_md,
    render_manifest,
)
from bughunter.orchestrator.tools_registry import build_runtime_tools, tool_specs
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult

_GOLDEN = Path(__file__).resolve().parent / "golden" / "routing_single_card.json"
_REGEN_ENV = "BUGHUNTER_REGEN_GOLDEN"
_PKG = Path(cli.__file__).resolve().parent
_SKILLS = _PKG / "skills"

CARD_ID = "golden-single-card"
# A test card (never a shipped one: editing models/*.yaml must not move this golden).
# Distinct non-default values everywhere, thinking switched off so the payload carries the
# template's switch; endpoint under *.invalid, API-key variable deliberately unset.
CARD_YAML = f"""\
id: {CARD_ID}
endpoint: http://llm-golden.invalid/v1
api_key_env: BUGHUNTER_GOLDEN_UNSET_KEY
model: golden-model-x
context_window: 16384
max_output_tokens: 777
kv_cache_budget_tokens: 12000
tool_output_max_tokens: 900
tokenizer: server
hf_tokenizer_id: null
tokenize_endpoint: /tokenize
chat_template: qwen3
tool_calling: prompted
reasoning: never
temperature: 0.35
top_p: 0.8
stop: ["<|golden-stop|>"]
request_timeout_s: 30
disable_thinking: true
"""

STANDALONE = "notes.example"
CAMPAIGN = "shop.example"
ATTACKER, VICTIM = "alice", "bob"
# Owners of the placeholder objects: even ids belong to the attacker, odd ids to the victim.
ID_MAP = {"/api/notes/{id}": [10, 11], "/api/profile/{id}": [20, 21]}
# What the fake katana "finds" when it crawls a given URL (benign placeholder paths).
CRAWL = {
    "https://notes.example/": ["https://notes.example/api/notes/1",
                               "https://notes.example/about"],
    "https://shop.example/": ["https://app.shop.example/x/1"],
}
# Paths RELATIVE to the state root: only the campaign target's lock (pid + ts) and its
# S2-3 card-use history. Any other target writing either file is still recorded.
SKIPPED_FILES = {f"bughunter_{CAMPAIGN}/.campaign.lock",
                 f"bughunter_{CAMPAIGN}/campaign_cards.jsonl"}

GlobalFlags = Callable[[Path], list[str]]


def model_flags(card_path: Path) -> list[str]:
    """The S2-0 recording: the single global ``--model`` lever."""
    return ["--model", str(card_path)]


# --- scripted model (payload level) ------------------------------------------------------

def _balanced(text: str, marker: str) -> dict[str, Any] | None:
    idx = text.find(marker)
    start = text.find("{", idx) if idx != -1 else -1
    if start == -1:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                obj = json.loads(text[start : i + 1])
                return obj if isinstance(obj, dict) else None
    return None


def _brain(messages: list[dict[str, Any]]) -> str:
    """Deterministic stand-in for the model, reading only what was POSTed."""
    users = [str(m["content"]) for m in messages if m["role"] == "user"]
    observed = any(u.startswith("OBSERVATION:") for u in users)
    state = _balanced(users[-1], "STATE SLICE:") or _balanced(users[-1], "CLAIM:") or {}
    action: dict[str, Any]
    if observed:
        action = {"tool": "final", "args": {}}
    elif isinstance(state.get("endpoints"), list):
        # surface: rank the offered view in REVERSE script order (a real model decision)
        ids = [str(e["id"]) for e in state["endpoints"] if isinstance(e, dict)]
        action = {"tool": "final", "args": {"ranking": [
            {"endpoint_id": eid, "reason": f"priority {n}"}
            for n, eid in enumerate(reversed(ids), start=1)
        ]}}
    elif "url_template" in state:
        action = {"tool": "idor_probe", "args": {
            k: state[k] for k in
            ("url_template", "id_self", "id_other", "identity_self", "identity_other")
        }}
    else:
        action = {"tool": "final", "args": {}}
    return json.dumps({"thought": "one scripted step", "action": action})


# --- the rig -----------------------------------------------------------------------------

@dataclass
class _Call:
    request: CompletionRequest
    card_id: str
    http: list[tuple[str, bytes]] = field(default_factory=list)


@dataclass
class Rig:
    calls: list[_Call] = field(default_factory=list)
    built: dict[str, int] = field(default_factory=dict)
    crawled: list[str] = field(default_factory=list)
    target_requests: list[str] = field(default_factory=list)
    _pending_http: list[tuple[str, bytes]] = field(default_factory=list)

    def bump(self, key: str) -> None:
        self.built[key] = self.built.get(key, 0) + 1

    def llm(self, request: httpx.Request) -> httpx.Response:
        body = request.content
        self._pending_http.append((str(request.url), body))
        payload = json.loads(body)
        text = _brain(payload["messages"])
        prompt = sum(len(str(m["content"]).split()) for m in payload["messages"])
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": text},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": len(text.split())},
        })

    def target(self, request: httpx.Request) -> httpx.Response:
        """Benign placeholder API: notes readable by any logged-in user (an IDOR),
        profiles owner-only; everything else 404."""
        self.target_requests.append(f"{request.method} {request.url}")
        auth = request.headers.get("authorization", "")
        parts = request.url.path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "api" or not parts[2].isdigit():
            return httpx.Response(404)
        kind, oid = parts[1], int(parts[2])
        owner = ATTACKER if oid % 2 == 0 else VICTIM
        if not auth:
            return httpx.Response(401, json={"error": "login required"})
        if kind == "profile" and owner not in auth:
            return httpx.Response(403, json={"error": "forbidden"})
        if kind in ("notes", "profile"):
            return httpx.Response(200, json={"kind": kind, "id": oid, "owner": owner})
        return httpx.Response(404)


class _RecordingProvider:
    """The REAL provider (MockTransport LLM), recording each request and its HTTP POST."""

    def __init__(self, rig: Rig, card: ModelCard) -> None:
        self._rig, self._card = rig, card
        self._real = OpenAICompatibleProvider(
            card, client=httpx.Client(transport=httpx.MockTransport(rig.llm)))

    def complete(self, req: CompletionRequest) -> CompletionResult:
        call = _Call(req, self._card.id)
        self._rig.calls.append(call)
        try:
            return self._real.complete(req)
        finally:
            call.http.extend(self._rig._pending_http)
            self._rig._pending_http.clear()


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


class _ReconRunner:
    """Only ``katana`` exists; it "finds" the placeholder URLs of ``CRAWL``."""

    def __init__(self, rig: Rig) -> None:
        self._rig = rig

    def available(self, tool: str) -> bool:
        return tool == "katana"

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None,
            cwd: str | None = None) -> CommandResult:
        url = argv[argv.index("-u") + 1]
        self._rig.crawled.append(url)
        out = "".join(f"{u}\n" for u in CRAWL.get(url, []))
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


def _uuid_counter() -> Callable[[], uuid.UUID]:
    n = 0

    def fake() -> uuid.UUID:
        nonlocal n
        n += 1
        return uuid.UUID(int=(n << 96) | n)  # hex[:8] (raw names, id suffixes) = counter

    return fake


def _install(monkeypatch: pytest.MonkeyPatch, rig: Rig) -> None:
    target_transport = httpx.MockTransport(rig.target)

    def provider(card: ModelCard) -> _RecordingProvider:
        rig.bump(f"provider:{card.id}")
        return _RecordingProvider(rig, card)

    def counter(card: ModelCard, provider: object = None) -> _Counter:
        rig.bump("make_counter")
        return _Counter()

    def http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        rig.bump("HttpClient")
        return HttpClient(guard, client=httpx.Client(transport=target_transport,
                                                     follow_redirects=False))

    def guard(scope: Any, target: str) -> ScopeGuard:
        rig.bump("build_guard")
        return ScopeGuard(scope.assets,
                          ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100))

    class _CountingLogger(TrajectoryLogger):
        """The real logger, counted at construction (I29: one per command)."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            rig.bump("TrajectoryLogger")
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(cli, "make_provider", provider)
    monkeypatch.setattr(cli, "TrajectoryLogger", _CountingLogger)
    monkeypatch.setattr(cli, "make_counter", counter)
    monkeypatch.setattr(cli, "HttpClient", http)
    monkeypatch.setattr(config, "build_guard", guard)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: _ReconRunner(rig))
    monkeypatch.setattr(uuid, "uuid4", _uuid_counter())
    monkeypatch.delenv("BUGHUNTER_GOLDEN_UNSET_KEY", raising=False)


# --- normalisation -----------------------------------------------------------------------

_ID_RE = re.compile(r"\b([a-z]{2})_[0-9a-f]{24}\b")
_RUN_RE = re.compile(r"\b[0-9a-f]{32}\b")
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?")
_RAW_RE = re.compile(r"(raw/[A-Za-z0-9_]+/)(\d+_\d+-[0-9a-f]{8})(?=\.[A-Za-z0-9]+)")
_LATENCY_RE = re.compile(r'("latency_ms":\s*)\d+')


def _static_parts() -> list[tuple[str, str]]:
    """Large static prompt parts -> named placeholders (longest first when applied)."""
    template = get_template(str(yaml.safe_load(CARD_YAML)["chat_template"]))
    dummy = HttpClient(ScopeGuard([], ExecutionPolicy(required_user_agent="t/1.0")),
                       client=httpx.Client(transport=httpx.MockTransport(
                           lambda r: httpx.Response(404))))
    _, cli_specs = build_runtime_tools(dummy, SessionStore(), include_cmdi=True,
                                       include_xss=True, include_sqli=True,
                                       include_ssti=True, include_open_redirect=True,
                                       include_cors=True, include_path_traversal=True,
                                       include_nosqli=True, include_jwt=True)
    parts = [
        ("<AGENTS_MD>", load_agents_md(_PKG)),
        ("<SKILL_MANIFEST>", render_manifest(load_manifest(_SKILLS))),
        ("<TOOL_CATALOG:cli>", template.wrap_tool_catalog(cli_specs)),
        ("<TOOL_CATALOG:default>", template.wrap_tool_catalog(tool_specs())),
    ]
    parts += [(f"<SKILL:{s}>", load_skill_md(_SKILLS, s))
              for s in ("surface", "idor", "validate", "recon")]
    return [(k, v) for k, v in parts if v]


class Normaliser:
    """Replace volatile values with placeholders numbered in order of first appearance."""

    def __init__(self, tmp_root: Path, state_root: Path, statics: list[tuple[str, str]]) -> None:
        self._statics = sorted(statics, key=lambda kv: -len(kv[1]))
        self._state = str(state_root)
        self._tmp = str(tmp_root)
        self._maps: dict[str, dict[str, str]] = {}

    def _token(self, kind: str, key: str, fmt: Callable[[int], str]) -> str:
        table = self._maps.setdefault(kind, {})
        if key not in table:
            table[key] = fmt(len(table) + 1)
        return table[key]

    def text(self, s: str) -> str:
        for placeholder, value in self._statics:
            s = s.replace(value, placeholder)
        # raw evidence file names (``<clock>-<uuid8>.<ext>``), absolute OR relative
        s = _RAW_RE.sub(lambda m: m.group(1) + self._token(
            "raw", m.group(2), lambda n: f"<raw_{n}>"), s)
        s = s.replace(self._state, "<STATE>").replace(self._tmp, "<TMP>")
        s = _ID_RE.sub(lambda m: self._token(
            f"id:{m.group(1)}", m.group(0), lambda n: f"<{m.group(1)}_{n}>"), s)
        s = _RUN_RE.sub(lambda m: self._token("run", m.group(0), lambda n: f"<run_{n}>"), s)
        s = _TS_RE.sub("<ts>", s)
        return _LATENCY_RE.sub(r'\1"<ms>"', s)

    def value(self, v: Any) -> Any:
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, list):
            return [self.value(x) for x in v]
        if isinstance(v, dict):
            return {self.text(str(k)): self.value(x) for k, x in v.items()}
        return v


def _request(req: CompletionRequest, norm: Normaliser) -> dict[str, Any]:
    return {
        "messages": [{"role": m.role, "content": norm.text(m.content), "name": m.name,
                      "tool_call_id": m.tool_call_id} for m in req.messages],
        "max_tokens": req.max_tokens, "stop": list(req.stop),
        "temperature": req.temperature, "top_p": req.top_p, "tools": norm.value(req.tools),
    }


def _http(url: str, body: bytes, req: CompletionRequest, norm: Normaliser) -> dict[str, Any]:
    """The POSTed body; each message is stored relative to the CompletionRequest one
    (``"=req"``, or ``{"=req+": suffix}`` for the thinking soft-switch) to stay compact."""
    payload = json.loads(body)
    messages: list[Any] = []
    for i, msg in enumerate(payload.pop("messages")):
        src = req.messages[i] if i < len(req.messages) else None
        content = str(msg.get("content", ""))
        if src is not None and msg.get("role") == src.role and content == src.content:
            entry: Any = "=req"
        elif src is not None and msg.get("role") == src.role and content.startswith(
                src.content):
            entry = {"=req+": content[len(src.content):]}
        else:
            entry = norm.value(msg)
        extra = {k: v for k, v in msg.items() if k not in ("role", "content")}
        messages.append(entry if not extra else {"msg": entry, **norm.value(extra)})
    return {"url": url, "keys": list(json.loads(body)), "body": norm.value(payload),
            "messages": messages}


def _files(root: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.relative_to(root).as_posix() not in SKIPPED_FILES}


def _file_changes(before: dict[str, bytes], after: dict[str, bytes],
                  norm: Normaliser) -> dict[str, Any]:
    """New / appended / rewritten / deleted files; JSONL appends as normalised lines."""
    out: dict[str, Any] = {}
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path), after.get(path)
        if old == new:
            continue
        key = norm.text(path)
        if new is None:
            out[key] = {"deleted": True}
        elif path.endswith(".jsonl") and old is not None and new.startswith(old):
            out[key] = {"appended": [norm.text(line) for line in
                                     new[len(old):].decode("utf-8").splitlines()]}
        elif path.endswith(".jsonl") and old is None:
            out[key] = {"created": [norm.text(line) for line in
                                    new.decode("utf-8").splitlines()]}
        else:
            out[key] = {"content": norm.text(new.decode("utf-8"))}
    return out


# --- the scenario --------------------------------------------------------------------------

@dataclass
class _Step:
    argv: list[str]
    exit: int
    stdout: str
    built: dict[str, int]
    calls: list[_Call]
    before: dict[str, bytes]
    after: dict[str, bytes]


@dataclass
class Recording:
    tmp_root: Path
    state_root: Path
    standalone: list[_Step]
    campaign: list[_Step]
    rig: Rig
    card_flags: list[str]


def _setup_target(target: str, assets: Sequence[str]) -> None:
    scope = config.scope_path(target)
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.write_text(json.dumps({"assets": list(assets), "exclusions": []}), encoding="utf-8")
    accounts = {
        "attacker": ATTACKER, "victim": VICTIM,
        "identities": {ATTACKER: {"Authorization": f"Bearer TOK-{ATTACKER}"},
                       VICTIM: {"Authorization": f"Bearer TOK-{VICTIM}"}},
        "model_hunt_identities": {who: [f"https://{a.replace('*', 'app')}" for a in assets]
                                  for who in (ATTACKER, VICTIM)},
        "id_map": ID_MAP,
    }
    (config.target_dir(target) / "accounts.json").write_text(json.dumps(accounts),
                                                            encoding="utf-8")


def _pending_checkpoint() -> str:
    store = CampaignStore(config.target_dir(CAMPAIGN))
    meta = store.load_meta()
    assert meta is not None
    ck = store.pending_checkpoint(meta.id)
    assert ck is not None
    return ck.id


def record_golden(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                  capsys: pytest.CaptureFixture[str],
                  flags: GlobalFlags = model_flags) -> Recording:
    """Run both scenarios through ``cli.main`` and return the raw recording."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(tmp_path)  # load_dotenv() reads ./.env: never the checkout's
    state_root = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state_root))
    card_path = tmp_path / "cards" / "golden.yaml"
    card_path.parent.mkdir(parents=True, exist_ok=True)
    card_path.write_text(CARD_YAML, encoding="utf-8")
    rig = Rig()
    _install(monkeypatch, rig)
    _setup_target(STANDALONE, [STANDALONE])
    _setup_target(CAMPAIGN, [CAMPAIGN, f"*.{CAMPAIGN}"])
    capsys.readouterr()

    def step(argv: list[str], expected: int) -> _Step:
        before, n_calls = _files(state_root), len(rig.calls)
        rig.built.clear()
        code = cli.main(argv)
        out = capsys.readouterr().out
        assert code == expected, (argv, code, out)
        return _Step(argv, code, out, dict(rig.built), rig.calls[n_calls:], before,
                     _files(state_root))

    llm = flags(card_path)
    standalone = [
        step(["recon", STANDALONE], 0),
        step([*llm, "surface", STANDALONE], 0),
        step([*llm, "hunt", STANDALONE], 0),
        step([*llm, "validate", STANDALONE], 0),
    ]
    campaign = [step([*llm, "campaign", "run", CAMPAIGN], EXIT_CHECKPOINT)]
    for final in (EXIT_CHECKPOINT, EXIT_CHECKPOINT, EXIT_DONE):
        campaign.append(step(["campaign", "approve", CAMPAIGN, _pending_checkpoint(), "--all"],
                             EXIT_DONE))
        campaign.append(step([*llm, "campaign", "resume", CAMPAIGN], final))
    campaign.append(step(["campaign", "status", CAMPAIGN], EXIT_DONE))
    return Recording(tmp_path, state_root, standalone, campaign, rig, llm)


def snapshot(rec: Recording) -> dict[str, Any]:
    """The comparable, normalised view of a recording (what the golden file stores)."""
    norm = Normaliser(rec.tmp_root, rec.state_root, _static_parts())

    n = len(rec.card_flags)
    # the joined flags as the CLI echoes them back (e.g. hunt's ``next:`` hint)
    flags_text = " ".join(rec.card_flags)

    def argv(a: list[str]) -> list[str]:
        # the global card flags are a marker: the same golden replays any flag spelling
        # that leads every phase to the one card (I29 (b)); stdout still shows them.
        head = ["<CARD_FLAGS>"] if a[:n] == rec.card_flags else [norm.text(x) for x in a[:n]]
        return [*head, *(norm.text(x) for x in a[n:])]

    def one(s: _Step) -> dict[str, Any]:
        return {
            "argv": argv(s.argv),
            "exit": s.exit,
            "built": dict(sorted(s.built.items())),
            "requests": [
                {"card_id": c.card_id, "request": _request(c.request, norm),
                 "http": [_http(url, body, c.request, norm) for url, body in c.http]}
                for c in s.calls
            ],
            "files": _file_changes(s.before, s.after, norm),
            "stdout": norm.text(s.stdout.replace(flags_text, "<CARD_FLAGS>")).splitlines(),
        }

    return {"static_prompt_parts": {k: hashlib.sha256(v.encode("utf-8")).hexdigest()
                                    for k, v in sorted(_static_parts())},
            "standalone": [one(s) for s in rec.standalone],
            "campaign": [one(s) for s in rec.campaign]}


def _dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n"


def compare_with_golden(snap: dict[str, Any], *, keys: Sequence[str] | None = None) -> None:
    """Assert ``snap`` equals the golden, command by command (optionally only ``keys``)."""
    assert _GOLDEN.exists(), f"missing golden {_GOLDEN}; record it with {_REGEN_ENV}=1"
    expected = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    assert snap.get("static_prompt_parts") == expected.get("static_prompt_parts"), (
        f"a static prompt part (AGENTS.md / skill / manifest / tool catalogue) changed: "
        f"its placeholder hides the bytes, the sha256 in {_GOLDEN.name} does not")
    for scenario in ("standalone", "campaign"):
        got, want = snap[scenario], expected[scenario]
        assert [s["argv"] for s in got] == [s["argv"] for s in want], scenario
        for i, (g, w) in enumerate(zip(got, want, strict=True)):
            for key in keys or sorted(set(g) | set(w)):
                assert g.get(key) == w.get(key), (
                    f"{scenario}[{i}] {' '.join(w['argv'])}: {key} drifted from {_GOLDEN.name}")
    if keys is None:
        body = {k: v for k, v in expected.items() if not k.startswith("_")}
        assert snap == body


# --- tests ---------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in the single-card golden")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def recording(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
              capsys: pytest.CaptureFixture[str]) -> Iterator[Recording]:
    yield record_golden(tmp_path, monkeypatch, capsys)


def test_single_card_matches_golden(recording: Recording) -> None:
    snap = snapshot(recording)
    if os.environ.get(_REGEN_ENV) == "1":
        doc = ("S2-0 single-card golden (tests/test_routing_single_card_golden.py), recorded "
               "before any routing code; PLAN §S2.8 I29. Regenerate only on purpose: "
               f"{_REGEN_ENV}=1 uv run pytest tests/test_routing_single_card_golden.py")
        _GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        _GOLDEN.write_text(_dump({"_doc": doc, **snap}), encoding="utf-8")
        pytest.fail(f"{_GOLDEN.name} regenerated ({_REGEN_ENV}=1); unset it and re-run")
    compare_with_golden(snap)


def test_recording_is_deterministic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture[str]) -> None:
    # Two independent recordings (other tmp roots, fresh ids) normalise identically: the
    # golden comparison can only fail on a real behaviour change.
    first = snapshot(record_golden(tmp_path / "a", monkeypatch, capsys))
    second = snapshot(record_golden(tmp_path / "b", monkeypatch, capsys))
    assert first == second


def test_recorded_behaviour_is_the_single_card_baseline(recording: Recording) -> None:
    # Sanity on what was recorded (independent of the golden bytes), so a regenerated
    # golden cannot quietly encode a broken baseline.
    flags = recording.card_flags
    steps = {" ".join(s.argv[2:] if s.argv[:2] == flags else s.argv): s
             for s in recording.standalone}
    assert set(steps) == {f"recon {STANDALONE}", f"surface {STANDALONE}",
                          f"hunt {STANDALONE}", f"validate {STANDALONE}"}
    assert steps[f"recon {STANDALONE}"].calls == []                    # recon: no LLM
    assert steps[f"surface {STANDALONE}"].calls                         # surface: the LLM
    llm_steps = [s for s in [*recording.standalone, *recording.campaign]
                 if s.argv[:2] == flags]
    assert len(llm_steps) == 7
    # BH33 (PLAN §BH33.6): one HttpClient per command, plus one per recon (2 assets, then the
    # discovered one)
    for s, clients in zip(llm_steps, (1, 1, 1, 3, 2, 1, 1), strict=True):
        # one card => ONE provider / counter / guard / logger per command
        assert s.built == {f"provider:{CARD_ID}": 1, "make_counter": 1, "build_guard": 1,
                           "HttpClient": clients, "TrajectoryLogger": 1}, s.argv
        assert {c.card_id for c in s.calls} <= {CARD_ID}
        for c in s.calls:
            (http_call,) = c.http
            assert http_call[0] == "http://llm-golden.invalid/v1/chat/completions"
            body = json.loads(http_call[1])
            assert (body["model"], body["max_tokens"], body["stop"]) == (
                "golden-model-x", 777, ["<|golden-stop|>"])
            assert body["chat_template_kwargs"] == {"enable_thinking": False}
    root = recording.state_root
    for target in (STANDALONE, CAMPAIGN):
        traj = root / f"bughunter_{target}" / "trajectories.jsonl"
        lines = traj.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        # every LLM phase ran, each on the single card
        assert {r["agent"] for r in records} == {"surface", "hunter", "validator"}, target
        assert {r["model_id"] for r in records} == {CARD_ID}, target

    meta_path = root / f"bughunter_{CAMPAIGN}" / "campaign.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert "routing" not in meta and meta["card_id"] == CARD_ID
    assert meta["state"] == "done" and len(meta["reports"]) == 2
    folded = {}
    findings = root / f"bughunter_{STANDALONE}" / "findings.jsonl"
    for line in findings.read_text("utf-8").splitlines():
        rec = json.loads(line)
        folded[rec["id"]] = rec
    assert [(f["title"], f["status"]) for f in folded.values()] == [
        ("IDOR on /api/notes/{id}", "validated")]
    assert all(".invalid" not in r for r in recording.rig.target_requests)


def test_missing_golden_fails_instead_of_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regeneration is opt-in only: without the switch a missing golden is a failure.
    monkeypatch.delenv(_REGEN_ENV, raising=False)
    monkeypatch.setitem(globals(), "_GOLDEN", tmp_path / "absent.json")
    with pytest.raises(AssertionError, match="missing golden"):
        compare_with_golden({"standalone": [], "campaign": []})
    assert not (tmp_path / "absent.json").exists()
