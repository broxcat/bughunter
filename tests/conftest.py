"""Suite-wide fixture: no test depends on the host's subfinder provider-keys file.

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
