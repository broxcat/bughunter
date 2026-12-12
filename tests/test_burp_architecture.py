"""S3-1 — architecture of the Burp MCP client (PLAN §S3.1, §S3.9).

* I41: no listening socket and no web server anywhere in ``src/`` (AST);
* I49: package separation BOTH ways — ``integrations/burp_mcp`` never imports the LLM / agent /
  MCP-server / target-emission paths, and they never import it; only ``transport_http``
  imports ``httpx`` and only ``transport_stdio`` imports ``subprocess``;
* I46 seams: the client and transports are constructed ONLY inside ``open_burp_client``;
  ``cli`` reaches it ONLY through the module-global ``_burp_client_factory`` (called by
  name at run time, never captured as a default nor aliased), with lazy imports; importing
  ``bughunter.cli`` or the pure package loads no Burp client/transport code.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_SRC = _REPO / "src" / "bughunter"
_PKG = _SRC / "integrations" / "burp_mcp"
_BURP = "bughunter.integrations.burp_mcp"

FORBIDDEN_FOR_BURP = ("bughunter.mcp", "bughunter.llm", "bughunter.agents",
                      "bughunter.orchestrator.react", "bughunter.orchestrator.pipeline",
                      "bughunter.tools.http")
ALLOWED_FOR_BURP = (_BURP, "bughunter.security", "bughunter.tools.safety", "bughunter.memory",
                    "bughunter.orchestrator.recon_pipeline", "bughunter.tools.recon.params")
NEVER_IMPORT_BURP = ("mcp", "agents", "orchestrator", "tools", "llm", "security", "memory",
                     "eval", "training", "skills")
WEB_MODULES = ("http.server", "socketserver", "wsgiref", "flask", "fastapi", "aiohttp",
               "starlette", "tornado", "bottle", "django", "uvicorn", "sanic", "werkzeug",
               "cherrypy", "twisted", "gunicorn", "hypercorn", "websockets", "falcon",
               "pyramid", "quart", "litestar", "xmlrpc.server")
LISTEN_CALLS = ("bind", "listen", "accept", "start_server", "start_unix_server",
                "create_server", "serve_forever")
CONSTRUCTED = ("BurpMcpClient", "StreamableHttpTransport", "StdioSubprocessTransport")


def _module_name(path: Path) -> str:
    rel = path.relative_to(_SRC.parent).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _imports(path: Path) -> Iterator[tuple[str, ast.stmt]]:
    """Absolute names of every import in ``path`` (relative imports resolved)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    pkg = _module_name(path).split(".")
    if path.name != "__init__.py":
        pkg = pkg[:-1]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node
        elif isinstance(node, ast.ImportFrom):
            base = pkg[: len(pkg) - node.level + 1] if node.level else []
            mod = ".".join([*base, *(node.module.split(".") if node.module else [])])
            yield mod, node
            for alias in node.names:  # ``from bughunter.tools import http`` style
                yield f"{mod}.{alias.name}", node


def _under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix + ".")


def _py(root: Path) -> list[Path]:
    files = sorted(root.rglob("*.py"))
    assert files, root
    return files


# --------------------------------------------------------------------------- I49


def test_package_files_are_the_plan_ones() -> None:
    assert {p.name for p in _PKG.glob("*.py")} >= {
        "__init__.py", "errors.py", "config.py", "allowlist.py", "jsonrpc.py", "transport.py",
        "transport_http.py", "transport_stdio.py", "client.py"}
    assert (_SRC / "integrations" / "__init__.py").exists()


def test_burp_package_never_imports_llm_mcp_agents_or_emission_paths() -> None:
    bad: list[str] = []
    for path in _py(_PKG):
        for name, node in _imports(path):
            if not _under(name, "bughunter"):
                continue
            if any(_under(name, f) for f in FORBIDDEN_FOR_BURP):
                bad.append(f"{path.name}:{node.lineno} forbidden {name}")
            # ``from X import Y`` also yields X.Y: check the module part against the allowlist
            if not any(_under(name, a) or _under(a, name) for a in ALLOWED_FOR_BURP):
                bad.append(f"{path.name}:{node.lineno} not allowed {name}")
    assert bad == []


def test_only_transport_http_imports_httpx_and_only_transport_stdio_subprocess() -> None:
    owners: dict[str, set[str]] = {"httpx": set(), "subprocess": set()}
    others: list[str] = []
    for path in _py(_PKG):
        for name, _node in _imports(path):
            top = name.split(".")[0]
            if top in owners:
                owners[top].add(path.name)
            if top in ("socket", "asyncio", "http", "urllib3", "requests", "ssl", "os.system"):
                others.append(f"{path.name}: {name}")
    assert owners == {"httpx": {"transport_http.py"}, "subprocess": {"transport_stdio.py"}}
    assert others == []


def test_nothing_but_cli_and_campaign_engine_imports_the_burp_package() -> None:
    bad: list[str] = []
    for path in _py(_SRC):
        if _PKG in path.parents:
            continue
        rel = path.relative_to(_SRC).as_posix()
        for name, node in _imports(path):
            if not _under(name, "bughunter.integrations"):
                continue
            if rel == "cli.py":
                continue  # checked (lazy / TYPE_CHECKING only) below
            if rel == "campaign/engine.py" and _under(name, f"{_BURP}.report"):
                continue  # S3-4: the TYPE BurpImportReport, from the pure report module
            bad.append(f"{rel}:{node.lineno} {name}")
    assert bad == []
    for top in NEVER_IMPORT_BURP:
        for path in sorted((_SRC / top).rglob("*.py")):
            assert not [n for n, _ in _imports(path) if _under(n, "bughunter.integrations")]


def _type_checking_blocks(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in tree.body:
        if (isinstance(node, ast.If) and isinstance(node.test, ast.Name)
                and node.test.id == "TYPE_CHECKING"):
            ids |= {id(n) for n in ast.walk(node)}
    return ids


def test_cli_imports_burp_lazily_only() -> None:
    tree = ast.parse((_SRC / "cli.py").read_text(encoding="utf-8"))
    typing_only = _type_checking_blocks(tree)
    for node in tree.body:  # module level
        if isinstance(node, ast.Import | ast.ImportFrom) and id(node) not in typing_only:
            names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
            assert not [n for n in names if "integrations" in n], ast.dump(node)


def test_importing_cli_or_the_pure_package_loads_no_burp_client_code() -> None:
    code = (
        "import sys, bughunter.cli; "
        "a = sorted(m for m in sys.modules if m.startswith('bughunter.integrations')); "
        "import bughunter.integrations.burp_mcp; "
        "b = sorted(m for m in sys.modules if m.startswith('bughunter.integrations')); "
        "print(a); print(b)"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=_REPO,
        env={"PYTHONPATH": str(_REPO / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
    ).stdout.splitlines()
    assert out[0] == "[]"  # bughunter.cli alone: no Burp module at all
    loaded = set(eval(out[1]))  # noqa: S307 - our own printed list literal
    assert loaded == {"bughunter.integrations", _BURP, f"{_BURP}.allowlist", f"{_BURP}.config",
                      f"{_BURP}.errors"}


def test_package_init_reexports_pure_modules_only() -> None:
    names = {n for n, _ in _imports(_PKG / "__init__.py") if _under(n, _BURP)}
    modules = {n.split(".")[3] for n in names if n.count(".") >= 3}
    assert modules <= {"config", "errors", "report"}


# --------------------------------------------------------------------------- I46 seams


def _calls_named(tree: ast.AST, names: tuple[str, ...]) -> Iterator[ast.Call]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(
                fn, ast.Attribute) else None
            if name in names:
                yield node


def _enclosing_functions(tree: ast.AST) -> dict[int, str]:
    owner: dict[int, str] = {}
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            for node in ast.walk(fn):
                owner[id(node)] = fn.name  # BFS: an inner function overwrites (innermost)
    return owner


def _annotation_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        annotations: list[ast.expr | None] = []
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            args = node.args
            annotations += [a.annotation for a in (*args.posonlyargs, *args.args,
                                                   *args.kwonlyargs, args.vararg, args.kwarg)
                            if a is not None]
            annotations.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            annotations.append(node.annotation)
        for ann in annotations:
            if ann is not None:
                ids |= {id(n) for n in ast.walk(ann)}
    return ids


def test_client_and_transports_are_built_only_in_open_burp_client() -> None:
    sites: list[str] = []
    for path in _py(_SRC):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        owner = _enclosing_functions(tree)
        for call in _calls_named(tree, CONSTRUCTED):
            where = owner.get(id(call), "<module>")
            sites.append(f"{path.relative_to(_SRC).as_posix()}:{where}")
    assert sorted(sites) == ["integrations/burp_mcp/client.py:open_burp_client"] * 3


def test_cli_reaches_burp_only_through_the_module_global_factory() -> None:
    tree = ast.parse((_SRC / "cli.py").read_text(encoding="utf-8"))
    typing_only = _type_checking_blocks(tree) | _annotation_nodes(tree)
    owner = _enclosing_functions(tree)
    # open_burp_client: imported and called inside _burp_client_factory only
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and "integrations" in node.module:
            for alias in node.names:
                if alias.name == "open_burp_client":
                    assert owner.get(id(node)) == "_burp_client_factory"
                    assert alias.asname is None
        if isinstance(node, ast.Name) and node.id in CONSTRUCTED and id(node) not in typing_only:
            # allowed in annotations / TYPE_CHECKING only, never as a runtime value
            raise AssertionError(f"cli names {node.id} at line {node.lineno}")
    calls = list(_calls_named(tree, ("open_burp_client",)))
    assert [owner.get(id(c)) for c in calls] == ["_burp_client_factory"]
    # _burp_client_factory: a module-level def, only ever CALLED by name inside functions
    defs = [n for n in tree.body if isinstance(n, ast.FunctionDef)
            and n.name == "_burp_client_factory"]
    assert len(defs) == 1
    uses = [n for n in ast.walk(tree) if isinstance(n, ast.Name)
            and n.id == "_burp_client_factory"]
    call_funcs = {id(c.func) for c in _calls_named(tree, ("_burp_client_factory",))}
    assert uses, "the factory is never used"
    for use in uses:
        assert isinstance(use.ctx, ast.Load) and id(use) in call_funcs, use.lineno
        assert owner.get(id(use)) not in (None, "_burp_client_factory")
    for fn in ast.walk(tree):  # never captured as a default argument
        if isinstance(fn, ast.FunctionDef | ast.Lambda):
            for default in [*fn.args.defaults, *fn.args.kw_defaults]:
                assert not (default is not None and any(
                    isinstance(n, ast.Name) and n.id == "_burp_client_factory"
                    for n in ast.walk(default)))


def test_no_eager_transport_at_import_time() -> None:
    # Module bodies of the package (outside functions/classes) build nothing.
    for path in _py(_PKG):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        owner = _enclosing_functions(tree)
        for call in _calls_named(tree, ("Client", "Popen", "HTTPTransport", *CONSTRUCTED)):
            assert id(call) in owner, f"{path.name}:{call.lineno}"


# --------------------------------------------------------------------------- I41


def test_no_listening_socket_nor_web_server_in_src() -> None:
    bad: list[str] = []
    for path in _py(_SRC):
        rel = path.relative_to(_SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for name, node in _imports(path):
            if any(_under(name, w) for w in WEB_MODULES):
                bad.append(f"{rel}:{node.lineno} imports {name}")
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in LISTEN_CALLS):
                bad.append(f"{rel}:{node.lineno} calls .{node.func.attr}()")
    assert bad == []
