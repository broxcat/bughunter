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
