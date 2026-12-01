"""``python -m bughunter`` — the runner's children are started this way (S4-3, hyp. 131):
the runner's own interpreter and virtualenv, no ``PATH`` lookup of a ``bughunter`` script."""

from __future__ import annotations

from bughunter.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
