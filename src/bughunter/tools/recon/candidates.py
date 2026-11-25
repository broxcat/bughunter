"""Curated recon candidates: (path_template, method, has_object_id).

A small, deterministic seed list of common REST shapes (object-id resources first,
since those are the IDOR surface). Extend per target; this is not a fuzzing wordlist.
"""

from __future__ import annotations

CANDIDATES: list[tuple[str, str, bool]] = [
    # object-id resources (the IDOR surface)
    ("/rest/basket/{id}", "GET", True),
    ("/api/Users/{id}", "GET", True),
    ("/api/BasketItems/{id}", "GET", True),
    ("/api/Addresss/{id}", "GET", True),
    ("/api/Cards/{id}", "GET", True),
    ("/api/Feedbacks/{id}", "GET", True),
    # collection / identity endpoints
    ("/rest/user/whoami", "GET", False),
    ("/api/Products", "GET", False),
    ("/api/Challenges", "GET", False),
]
