"""PLAN S10-FIX-UA (I295): no test inherits the runner's ``$BUGHUNTER_USER_AGENT``.

Meaningful when the suite runs with the variable exported in the shell: the autouse
fixture of ``conftest.py`` must have removed it before the test body runs, so the UA
resolution falls through to the fallback (``config.toml`` is under a tmp
``$XDG_CONFIG_HOME`` and absent).
"""

from __future__ import annotations

import os

from bughunter import config
from bughunter.security.policy import FALLBACK_USER_AGENT


def test_user_agent_env_is_absent_at_test_start() -> None:
    assert "BUGHUNTER_USER_AGENT" not in os.environ


def test_resolve_user_agent_without_setenv_is_the_fallback() -> None:
    assert not config.user_config_path().exists()
    assert config.resolve_user_agent(None) == (FALLBACK_USER_AGENT, "fallback")
