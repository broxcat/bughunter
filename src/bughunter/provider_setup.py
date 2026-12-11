"""``bughunter setup`` as a provider configurator (PLAN §S9-D.3–§S9-D.6): pure validation, then
the few files of the user config folder, each written atomically.

No terminal I/O here (the CLI asks and prints), no network, no ``.env``. A key only ever
reaches ``credentials.env`` (mode 0600) of :func:`config.user_config_dir`: never a message,
an exception, a card, ``config.toml`` nor any file elsewhere. Imports ``config``, ``assets``
and ``llm``; never ``cli``.
"""

from __future__ import annotations

import importlib.resources
import ipaddress
import json
import os
import re
import shutil
import stat
import string
import tempfile
import tomllib
import uuid
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, Literal
from urllib.parse import urlsplit

from bughunter import config
from bughunter.assets import CARD_NAME_RE
from bughunter.llm import is_anthropic_card, load_model_card
from bughunter.llm.anthropic_provider import ANTHROPIC_HOST

ProviderKind = Literal["anthropic", "openai-compatible"]
FileAction = Literal["created", "updated", "replaced", "unchanged"]
CredentialsAction = Literal["stored", "unchanged", "permissions fixed"]

PROVIDERS: Final[tuple[ProviderKind, ...]] = ("anthropic", "openai-compatible")
CONFIG_TEMPLATE: Final = "config.example.toml"
CARD_TEMPLATE: Final = "card.openai-compatible.yaml.in"
DEFAULT_CUSTOM_CARD: Final = "local"
DEFAULT_CONTEXT_WINDOW: Final = 32768
CONTEXT_WINDOW_RANGE: Final = (4096, 1_048_576)
MODEL_ID_RE: Final = re.compile(r"[\x21-\x7e]{1,128}")  # fullmatch
ENDPOINT_MAX: Final = 2048
CREDENTIALS_HEADER: Final = ("# bughunter API keys (mode 0600). Loaded after ./.env; the shell "
                             "environment wins.")
KEY_RULE: Final = "a key is 1 to 1024 printable ASCII characters, without spaces"
_COMPLETIONS_SUFFIX: Final = "/chat/completions"
_MODEL_LINE = re.compile(r"""^[ \t]*(model|"model"|'model')[ \t]*=""", re.MULTILINE)


class SetupError(ValueError):
    """A refused setup: the complete message, never a secret (no key, length nor prefix).
    The CLI prints ``error: setup: <message>`` and exits :attr:`exit_code` (2; 1 when a file
    changed under setup)."""

    def __init__(self, message: str, *, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class SetupRequest:
    provider: ProviderKind
    card_name: str
    endpoint: str | None = None
    model_id: str | None = None
    api_key_env: str | None = None
    context_window: int = DEFAULT_CONTEXT_WINDOW
    force: bool = False
    key: str | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class SetupResult:
    config_path: Path
    config_action: FileAction
    model: str
    card_path: Path | None
    card_action: FileAction | None
    endpoint: str | None
    key_env: str | None
    credentials_path: Path | None
    credentials_action: CredentialsAction | None
    notes: tuple[str, ...]


# --- moved from cli.py (S5-B, §S5.10.4), bodies unchanged ----------------------------------------

def config_template() -> bytes:
    return importlib.resources.files("bughunter").joinpath(CONFIG_TEMPLATE).read_bytes()


def create_config_dir(folder: Path) -> None:
    """``folder`` and its parents; the leaf 0o700 when created HERE, an existing one left as
    it is (mode included)."""
    try:
        folder.mkdir(parents=True, mode=0o700)
    except FileExistsError:
        return
    os.chmod(folder, 0o700)


def create_exclusive(path: Path, data: bytes) -> bool:
    """``data`` as ``path`` iff absent (``lstat`` ENOENT): a 0o600 temporary of the same folder,
    then ``os.link`` (atomic, exclusive). ``False``: ``path`` exists, whatever it is (an invalid
    file, a link), and is left untouched."""
    try:
        path.lstat()
    except FileNotFoundError:
        pass
    else:
        return False
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, path)
        except FileExistsError:
            return False
        return True
    finally:
        with suppress(OSError):
            tmp.unlink()


# --- names ---------------------------------------------------------------------------------------

def shipped_card_names() -> list[str]:
    """Sorted stems of the SHIPPED cards (``config.models_dir()/*.yaml``, files only)."""
    try:
        return sorted(p.stem for p in config.models_dir().glob("*.yaml") if p.is_file())
    except OSError:
        return []


def _shipped_key_env(name: str) -> str | None:
    return load_model_card(config.models_dir() / f"{name}.yaml").api_key_env


def anthropic_card_names() -> list[str]:
    """The shipped cards that load and select the native Anthropic provider (an unreadable
    or invalid card is left out)."""
    names: list[str] = []
    for name in shipped_card_names():
        try:
            card = load_model_card(config.models_dir() / f"{name}.yaml")
        except Exception:  # noqa: BLE001 - an unusable card is simply not offered
            continue
        if is_anthropic_card(card):
            names.append(name)
    return names


def default_card_name() -> str:
    """The ``model`` of the embedded config template: no card name is written in code."""
    value = tomllib.loads(config_template().decode("utf-8")).get("model")
    if not isinstance(value, str) or not value:
        raise SetupError(f"the embedded {CONFIG_TEMPLATE} has no model line")
    return value


# --- pure validation and rendering ---------------------------------------------------------------

def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_endpoint(url: str, *, with_key: bool) -> str:
    """The endpoint normalized (``rstrip("/")``), or :class:`SetupError`: ``http``/``https``,
    a host, a valid port, no userinfo / query / fragment / blank / control / non-ASCII
    character, at most :data:`ENDPOINT_MAX` characters, not ending in ``/chat/completions``,
    not Anthropic's host; ``http`` with a key name => a loopback host."""
    if not url:
        raise SetupError("--endpoint: empty")
    if len(url) > ENDPOINT_MAX:
        raise SetupError(f"--endpoint: longer than {ENDPOINT_MAX} characters")
    if any(not 0x21 <= ord(c) <= 0x7E for c in url) or "\\" in url:
        raise SetupError("--endpoint: blank, control, backslash or non-ASCII character (use "
                         "the punycode form of a host)")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise SetupError("--endpoint: not a valid URL (host or port)") from None
    if parts.scheme not in ("http", "https"):
        raise SetupError("--endpoint: the scheme must be http or https")
    if "@" in parts.netloc:
        raise SetupError("--endpoint: no user or password in the URL (a key goes to "
                         "--key-stdin or the prompt)")
    host = parts.hostname or ""
    if not host:
        raise SetupError("--endpoint: no host")
    if port == 0:
        raise SetupError("--endpoint: not a valid URL (host or port)")
    if "?" in url or "#" in url:
        raise SetupError("--endpoint: no query nor fragment")
    if parts.path.rstrip("/").lower().endswith(_COMPLETIONS_SUFFIX):
        raise SetupError("--endpoint: give the base URL, without /chat/completions (it is "
                         "appended)")
    if host.rstrip(".") == ANTHROPIC_HOST:
        raise SetupError("--endpoint: this is the Anthropic API: use --provider anthropic")
    if parts.scheme == "http" and with_key and not _is_loopback(host):
        raise SetupError("--endpoint: a key is never sent over plain http to another "
                         "machine: use https, or a loopback host (localhost, 127.0.0.1, ::1)")
    return url.rstrip("/")


def _derived(context_window: int) -> tuple[int, int, int]:
    """``(max_output_tokens, kv_cache_budget_tokens, tool_output_max_tokens)``."""
    out = min(8192, context_window // 8)
    return out, context_window - out, min(4000, context_window // 16)


def render_card(req: SetupRequest) -> bytes:
    """The card YAML of an ``openai-compatible`` request (the data template; strings as
    ``json.dumps``, i.e. YAML double-quoted scalars)."""
    if req.endpoint is None or req.model_id is None:
        raise SetupError("an openai-compatible card needs an endpoint and a model id")
    template = importlib.resources.files("bughunter").joinpath(CARD_TEMPLATE)
    out, kv, tool = _derived(req.context_window)
    key_line = (f"api_key_env: {json.dumps(req.api_key_env)}  # NAME of the variable holding "
                "the key, never the key" if req.api_key_env is not None
                else "# keyless endpoint: no api_key_env, no Authorization header")
    text = string.Template(template.read_text(encoding="ascii")).substitute(
        id=json.dumps(req.card_name), endpoint=json.dumps(req.endpoint),
        model=json.dumps(req.model_id), context_window=str(req.context_window),
        max_output_tokens=str(out), kv_cache_budget_tokens=str(kv),
        tool_output_max_tokens=str(tool), api_key_env_line=key_line)
    return text.encode("ascii")


def _parse_config_text(text: str) -> config.UserConfig:
    try:
        return config._parse_user_config(config.user_config_path(), text.encode("utf-8"))
    except config.ConfigFileError as exc:
        raise SetupError(f"invalid config file {exc.path}: {exc.reason}") from None


def set_model_line(text: str, name: str) -> str:
    """``text`` with its ONE top-level ``model`` line replaced by ``model = "<name>"`` (its line
    ending kept, no other byte changed); none => appended last; more than one =>
    :class:`SetupError`. The result must parse with ``model == name`` and the same
    ``user_agent``, ``rps`` and ``routing``."""
    if CARD_NAME_RE.fullmatch(name) is None:
        raise SetupError("not a valid card name")
    line = f'model = "{name}"'
    found = list(_MODEL_LINE.finditer(text))
    if len(found) > 1:
        raise SetupError(f"{config.user_config_path()}: more than one model line; edit it "
                         "by hand")
    if found:
        start = found[0].start()
        end = text.find("\n", start)
        end = len(text) if end < 0 else end
        if end > start and text[end - 1] == "\r" and end < len(text):
            end -= 1
        result = text[:start] + line + text[end:]
    else:
        result = text + ("\n" if text and not text.endswith("\n") else "") + line + "\n"
    before, after = _parse_config_text(text), _parse_config_text(result)
    if after.model != name or (before.user_agent, before.rps, before.routing) != (
            after.user_agent, after.rps, after.routing):
        raise SetupError(f"{config.user_config_path()}: cannot set the model line safely; "
                         "edit it by hand")
    return result


def _entry_name(raw: str) -> str | None:
    entry = config._credential_line(raw)
    return None if entry is None else entry[0]


def set_credential(text: str, name: str, value: str) -> str:
    """``credentials.env`` with ``NAME=value``: ``""`` => the header and the pair; else the
    lines of that name removed, the pair appended last, every other line intact; the pair
    already alone and identical => ``text`` unchanged."""
    if config.API_KEY_ENV_RE.fullmatch(name) is None:
        raise SetupError(f"{name!r} is not a key variable name")
    if config.SECRET_RE.fullmatch(value) is None:
        raise SetupError(KEY_RULE)
    if not text:
        return f"{CREDENTIALS_HEADER}\n{name}={value}\n"
    lines = text.splitlines(keepends=True)
    same = [i for i, raw in enumerate(lines) if _entry_name(raw) == name]
    if len(same) == 1:
        entry = config._credential_line(lines[same[0]])
        if entry is not None and entry[1] == value:
            return text
    kept = "".join(raw for i, raw in enumerate(lines) if i not in same)
    if kept and not kept.endswith("\n"):
        kept += "\n"
    return f"{kept}{name}={value}\n"


def preflight() -> None:
    """``config.toml`` alone: absent, or a REGULAR file (never a link) valid for
    :func:`config.load_user_config`; else :class:`SetupError` (the reason, never a value)."""
    path = config.user_config_path()
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    except NotADirectoryError:
        return
    except OSError as exc:
        raise SetupError(f"cannot read {path}: {exc.strerror or type(exc).__name__}") from None
    if stat.S_ISLNK(st.st_mode):
        raise SetupError(f"{path} is a symbolic link; edit it by hand")
    if not stat.S_ISREG(st.st_mode):
        raise SetupError(f"{path} is not a regular file; edit it by hand")
    try:
        config.load_user_config()
    except config.ConfigFileError as exc:
        raise SetupError(f"invalid config file {exc.path}: {exc.reason}") from None


# --- apply ---------------------------------------------------------------------------------------

def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise SetupError(f"cannot read {path}: {exc.strerror or type(exc).__name__}") from None


def _read_regular(path: Path, what: str) -> tuple[bytes, os.stat_result] | None:
    """``None`` (absent) or the bytes of a REGULAR file with its ``lstat``; a link or any other
    kind => :class:`SetupError`, even with ``--force``."""
    st = _lstat(path)
    if st is None:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise SetupError(f"{path} is not a regular file (or is a link); {what}")
    try:
        return path.read_bytes(), st
    except OSError as exc:
        raise SetupError(f"cannot read {path}: {exc.strerror or type(exc).__name__}") from None


def _same(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_ino, a.st_mtime_ns, a.st_size) == (b.st_ino, b.st_mtime_ns, b.st_size)


def _changed(path: Path) -> SetupError:
    return SetupError(f"{path} changed during setup; nothing written to it", exit_code=1)


def _replace(path: Path, data: bytes, *, expect: os.stat_result | None = None) -> None:
    """``data`` as ``path``: a 0o600 temporary of the same folder, fsync, ``os.replace``.
    ``expect``: ``path``'s ``lstat`` must still be that one right before the replace (else
    :func:`_changed`, the file left as it is)."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if expect is not None:
            now = _lstat(path)
            if now is None or not _same(now, expect):
                raise _changed(path)
        os.replace(tmp, path)
    finally:
        with suppress(OSError):
            tmp.unlink()


def _write(path: Path, step: Callable[[], object]) -> None:
    """Run one write step; an ``OSError`` names ``path`` (never a temporary)."""
    try:
        step()
    except OSError as exc:
        raise OSError(exc.errno, exc.strerror or type(exc).__name__, str(path)) from None


def _write_created(path: Path, data: bytes) -> None:
    """``path`` created exclusively; a racing creator => :func:`_changed` (exit 1)."""
    try:
        created = create_exclusive(path, data)
    except OSError as exc:
        raise OSError(exc.errno, exc.strerror or type(exc).__name__, str(path)) from None
    if not created:
        raise _changed(path)


def _write_replace(path: Path, data: bytes, *, expect: os.stat_result | None = None) -> None:
    _write(path, lambda: _replace(path, data, expect=expect))


def _fix_mode(path: Path, expect: os.stat_result) -> None:
    """``chmod 600`` of the SAME file (never followed through a link, never rewritten: inode
    and bytes kept); another file there by now => :func:`_changed`."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (expect.st_dev,
                                                                      expect.st_ino):
            raise _changed(path)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _write_mode(path: Path, expect: os.stat_result) -> None:
    _write(path, lambda: _fix_mode(path, expect))


def _write_card(path: Path, data: bytes, force: bool) -> None:
    _write(path.parent, lambda: create_config_dir(path.parent))
    if force:
        _write_replace(path, data)
    else:
        _write_created(path, data)


def _check_card(req: SetupRequest, endpoint: str) -> bytes:
    """The rendered card, loaded back from a private temporary folder: it must be the card
    asked for, on the generic provider."""
    data = render_card(req)
    folder = Path(tempfile.mkdtemp(prefix="bughunter-card-"))
    try:
        path = folder / f"{req.card_name}.yaml"
        path.write_bytes(data)
        try:
            card = load_model_card(path)
        except Exception as exc:  # noqa: BLE001 - reported without the card's text
            raise SetupError(f"the rendered card does not load ({type(exc).__name__})") from None
        if (card.id, card.endpoint, card.model, card.api_key_env, card.provider) != (
                req.card_name, endpoint, req.model_id, req.api_key_env, None) or (
                is_anthropic_card(card)):
            raise SetupError("the rendered card does not load back as asked")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return data


def _validate(req: SetupRequest) -> tuple[SetupRequest, str | None]:
    """The request normalized and the key's variable name; every field checked (pure)."""
    if req.provider not in PROVIDERS:
        raise SetupError(f"unknown provider (use {' or '.join(PROVIDERS)})")
    if CARD_NAME_RE.fullmatch(req.card_name) is None:
        raise SetupError("--card-name: not a valid card name (1 to 64 of A-Z a-z 0-9 . _ -, "
                         "starting with a letter or a digit)")
    if req.key is not None and config.SECRET_RE.fullmatch(req.key) is None:
        raise SetupError(KEY_RULE)
    if req.provider == "anthropic":
        if (req.endpoint, req.model_id, req.api_key_env, req.force) != (None, None, None, False) \
                or req.context_window != DEFAULT_CONTEXT_WINDOW:
            raise SetupError("--provider anthropic uses a shipped card as is (no --endpoint, "
                             "--model-id, --api-key-env, --context-window nor --force)")
        names = anthropic_card_names()
        if req.card_name not in names:
            raise SetupError(f"--card-name: not a shipped Anthropic card (known: "
                             f"{', '.join(names) or 'none'})")
        key_env = _shipped_key_env(req.card_name)
        if req.key is not None and key_env is None:
            raise SetupError(f"the card {req.card_name} names no key variable")
        return req, key_env
    if req.card_name in shipped_card_names():
        raise SetupError(f"--card-name: {req.card_name} is a shipped card; choose another name")
    if req.endpoint is None or req.model_id is None:
        raise SetupError("--provider openai-compatible requires --endpoint and --model-id")
    if req.api_key_env is not None and config.API_KEY_ENV_RE.fullmatch(req.api_key_env) is None:
        raise SetupError("--api-key-env: a variable name of A-Z 0-9 _ ending in _KEY or _TOKEN")
    endpoint = validate_endpoint(req.endpoint, with_key=req.api_key_env is not None)
    if MODEL_ID_RE.fullmatch(req.model_id) is None:
        raise SetupError("--model-id: 1 to 128 printable ASCII characters, without spaces")
    low, high = CONTEXT_WINDOW_RANGE
    if isinstance(req.context_window, bool) or not low <= req.context_window <= high:
        raise SetupError(f"--context-window: an integer from {low} to {high}")
    if req.key is not None and req.api_key_env is None:
        raise SetupError("--key-stdin requires --api-key-env")
    return replace(req, endpoint=endpoint), req.api_key_env


def apply_setup(req: SetupRequest) -> SetupResult:
    """Validate EVERYTHING, then write only what differs, in this order: the folder, the user
    ``models/`` folder and the card [openai-compatible], ``credentials.env`` [a key],
    ``config.toml`` LAST (never a ``model`` naming an absent card). :class:`SetupError`
    (nothing written, or a file changed under setup) | ``OSError`` naming the file."""
    req, key_env = _validate(req)
    folder = config.user_config_dir()
    notes: list[str] = []
    card_data: bytes | None = None
    card_path: Path | None = None
    card_action: FileAction | None = None
    if req.provider == "openai-compatible":
        assert req.endpoint is not None
        card_data = _check_card(req, req.endpoint)
    preflight()
    if card_data is not None:
        card_path = folder / "models" / f"{req.card_name}.yaml"
        current = _read_regular(card_path, "edit or remove it by hand")
        if current is None:
            card_action = "created"
        elif current[0] == card_data:
            card_action = "unchanged"
        elif req.force:
            card_action = "replaced"
        else:
            raise SetupError(f"{card_path} exists and differs; rerun with --force to replace it")
    else:
        user_card = folder / "models" / f"{req.card_name}.yaml"
        if _lstat(user_card) is not None:
            notes.append(f"{user_card} masks the shipped card {req.card_name}: it is the one "
                         "used")
    cred_path: Path | None = None
    cred_action: CredentialsAction | None = None
    cred_stat: os.stat_result | None = None
    cred_text = new_cred = ""
    if req.key is not None and key_env is not None:
        cred_path = config.user_credentials_path()
        current_cred = _read_regular(cred_path, "fix it by hand")
        if current_cred is not None:
            try:
                cred_text = current_cred[0].decode("utf-8")
                config._credential_entries(cred_text)
            except (UnicodeDecodeError, config._CredentialsRefused) as exc:
                reason = "not UTF-8" if isinstance(exc, UnicodeDecodeError) else str(exc)
                raise SetupError(f"{cred_path}: {reason}; fix it by hand") from None
        try:
            dir_mode: int | None = os.stat(folder).st_mode
        except OSError:
            dir_mode = None
        if dir_mode is not None and stat.S_ISDIR(dir_mode) and dir_mode & 0o022:
            raise SetupError(f"{folder} is writable by group or others; run: chmod 700 {folder}")
        new_cred = set_credential(cred_text, key_env, req.key)
        if new_cred != cred_text:
            cred_action = "stored"
        elif current_cred is not None and current_cred[1].st_mode & 0o077:
            # setup is its sole writer: an open mode on unchanged bytes is restored in place
            if current_cred[1].st_uid != os.geteuid():
                raise SetupError(f"{cred_path} is readable by group or others and not owned by "
                                 "you; fix it by hand")
            cred_action, cred_stat = "permissions fixed", current_cred[1]
        else:
            cred_action = "unchanged"
        if key_env in os.environ:
            notes.append(f"{key_env} is already set in the environment: it wins over "
                         f"{cred_path}")
    config_path = config.user_config_path()
    current_config = _read_regular(config_path, "edit it by hand")
    if current_config is None:
        config_text = config_template().decode("utf-8")
        new_config = set_model_line(config_text, req.card_name)
        config_action: FileAction = "created"
    else:
        try:
            config_text = current_config[0].decode("utf-8")
        except UnicodeDecodeError:
            raise SetupError(f"invalid config file {config_path}: not UTF-8") from None
        new_config = set_model_line(config_text, req.card_name)
        config_action = "unchanged" if new_config == config_text else "updated"
    if _parse_config_text(new_config).routing is not None:
        notes.append(f"routing in {config_path} is kept: the phases it lists use their own "
                     "cards")

    # --- writes (only what differs) ---
    _write(folder, lambda: create_config_dir(folder))
    if card_path is not None and card_data is not None and card_action != "unchanged":
        _write_card(card_path, card_data, card_action == "replaced")
    if cred_path is not None and cred_action == "stored":
        _write_replace(cred_path, new_cred.encode("utf-8"))
    elif cred_path is not None and cred_stat is not None:
        _write_mode(cred_path, cred_stat)
    if current_config is None:
        _write_created(config_path, new_config.encode("utf-8"))
    elif config_action == "updated":
        _write_replace(config_path, new_config.encode("utf-8"), expect=current_config[1])
    return SetupResult(
        config_path=config_path, config_action=config_action, model=req.card_name,
        card_path=card_path, card_action=card_action, endpoint=req.endpoint,
        key_env=key_env, credentials_path=cred_path, credentials_action=cred_action,
        notes=tuple(notes))
