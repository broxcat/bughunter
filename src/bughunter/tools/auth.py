"""Authentication helpers for authorized testing (OWASP Juice Shop in P1).

Login/registration are MUTATING requests against a local test target. They return an
:class:`Identity` whose bearer lives in a :class:`SessionStore`, never in a tool's args.
"""

from __future__ import annotations

import json
from typing import Any

from bughunter.security.policy import TestCategory

from .base import Identity
from .http import HttpClient

_JSON = {"Content-Type": "application/json", "Accept": "application/json"}
_CATEGORY: TestCategory = "AUTHENTICATED_TESTING"


class AuthError(RuntimeError):
    """Raised when login/registration does not yield a usable session."""


def _post_json(http: HttpClient, url: str, payload: dict[str, Any]) -> tuple[int, Any]:
    resp = http.request(
        "POST", url, _CATEGORY, headers=dict(_JSON), mutating=True,
        content=json.dumps(payload).encode("utf-8"),
    )
    try:
        body = json.loads(resp.body.decode("utf-8", errors="replace")) if resp.body else None
    except json.JSONDecodeError:
        body = None
    return resp.status, body


def register_juiceshop(http: HttpClient, base: str, email: str, password: str) -> None:
    """Register a user (idempotent-ish: a duplicate email is treated as success)."""
    url = f"{base.rstrip('/')}/api/Users/"
    status, _ = _post_json(http, url, {"email": email, "password": password})
    if status not in (200, 201, 400, 409):  # 400/409: already exists
        raise AuthError(f"registration failed at {url}: HTTP {status}")


def login_juiceshop(http: HttpClient, base: str, email: str, password: str) -> tuple[Identity, int]:
    """Log in and return (Identity, basket_id). The bearer is kept in the Identity only."""
    url = f"{base.rstrip('/')}/rest/user/login"
    status, body = _post_json(http, url, {"email": email, "password": password})
    if status != 200 or not isinstance(body, dict):
        raise AuthError(f"login failed at {url}: HTTP {status}")
    auth = body.get("authentication")
    if not isinstance(auth, dict) or not auth.get("token"):
        raise AuthError("login response carried no token")
    token = str(auth["token"])
    bid = auth.get("bid")
    identity = Identity(label=email, headers={"Authorization": f"Bearer {token}"})
    return identity, int(bid) if isinstance(bid, int) else 0


def add_basket_item(
    http: HttpClient, base: str, identity: Identity, basket_id: int, product_id: int
) -> None:
    """Give a basket distinguishing content so a cross-user read is unambiguous."""
    url = f"{base.rstrip('/')}/api/BasketItems/"
    headers = {**_JSON, **identity.headers}
    payload = {"BasketId": basket_id, "ProductId": product_id, "quantity": 1}
    http.request(
        "POST", url, _CATEGORY, headers=headers, mutating=True,
        content=json.dumps(payload).encode("utf-8"),
    )
