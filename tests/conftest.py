"""Suite-wide fixtures: no test depends on the host's subfinder provider-keys file, nor
writes to the real XDG state / config dirs (S5.7(1)).

PLAN §S4.17.6 (hyp. 260): a real ``/etc/bughunter/subfinder-providers.yaml`` (e.g. on the
VPS, unreadable to the test user) would make every subfinder step a skipped step and break
unrelated tests. The default is patched at MODULE level (it is read at call time), so the
harnesses that clear ``BUGHUNTER_*`` from the environment cannot bring it back.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bughunter.tools.recon import external


@pytest.fixture(autouse=True)
def _no_host_subfinder_providers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(external, "DEFAULT_SUBFINDER_PROVIDERS",
                        str(tmp_path / "absent-subfinder-providers.yaml"))
    monkeypatch.delenv(external.SUBFINDER_PROVIDERS_ENV, raising=False)


@pytest.fixture(autouse=True)
def _xdg_roots_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """S5.7(1): the runner root (``$XDG_STATE_HOME/bughunter``) and the placeholder config
    dir resolve under ``tmp_path`` (NOT created), so no test writes to the real
    ``~/.local/state`` or ``~/.config``. ``BUGHUNTER_STATE_DIR`` stays each test's own."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture(autouse=True)
def _no_ambient_user_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    """PLAN S10-FIX-UA (I295): the User-Agent a test sees never depends on the runner's
    shell. ``resolve_user_agent`` reads ``$BUGHUNTER_USER_AGENT`` (scope.json > config.toml >
    env > fallback), so an exported value turned the rendered ``source:`` into ``env`` and
    made the goldens host-dependent. Removed before every test; a test exercising the
    ``env`` source sets its own fixed value in its body/rig (it runs after this fixture).
    ``config.toml`` / ``credentials.env`` live under ``$XDG_CONFIG_HOME`` only, already in
    ``tmp_path`` (:func:`_xdg_roots_in_tmp`)."""
    monkeypatch.delenv("BUGHUNTER_USER_AGENT", raising=False)
