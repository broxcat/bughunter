"""Credential scrubbing (tools/safety.py)."""

from __future__ import annotations

import json

from bughunter.tools.safety import (
    is_safe_read_url,
    redact_args,
    redact_observation_text,
    safe_observation_url,
)


def test_bearer_token_redacted() -> None:
    out = redact_observation_text("Authorization: Bearer abc.DEF-123_xyz==")
    assert "abc.DEF" not in out
    assert "[REDACTED" in out


def test_jwt_redacted() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4"
    out = redact_observation_text(f"token={jwt}")
    assert jwt not in out
    assert "[REDACTED" in out


def test_cookie_and_apikey_kv_redacted() -> None:
    out = redact_observation_text("Set-Cookie: session=deadbeef; api_key=SECRETVALUE")
    assert "deadbeef" not in out
    assert "SECRETVALUE" not in out


def test_json_sensitive_keys_scrubbed() -> None:
    payload = json.dumps({"user": "alice", "password": "hunter2", "nested": {"token": "T0P"}})
    out = redact_observation_text(payload)
    assert "hunter2" not in out
    assert "T0P" not in out
    assert "alice" in out  # non-sensitive values preserved
    # still valid JSON
    reloaded = json.loads(out)
    assert reloaded["password"] == "[REDACTED CREDENTIAL]"
    assert reloaded["nested"]["token"] == "[REDACTED CREDENTIAL]"


def test_url_credentials_and_long_token_stripped() -> None:
    url = "https://user:pass@example.com/session/ABCDEF/data?access_token=zzz&ok=1"
    safe = safe_observation_url(url)
    assert "user:pass" not in safe
    assert "pass@" not in safe
    assert "zzz" not in safe
    assert "[REDACTED]" in safe


def test_url_in_free_text_is_sanitized() -> None:
    out = redact_observation_text("see https://u:p@h.example.com/x?token=SEKRIT for details")
    assert "u:p@" not in out
    assert "SEKRIT" not in out


def test_is_safe_read_url_reexport() -> None:
    assert is_safe_read_url("https://example.com/profile")
    assert not is_safe_read_url("https://example.com/account/delete")


# --- action.args scrubbing before trajectory write (P0 decision, point 7) -------


def test_redact_args_masks_sensitive_keys_at_any_depth() -> None:
    args = {
        "password": "hunter2",
        "headers": {"Authorization": "Bearer abc", "Cookie": "sid=1"},
        "nested": [{"api_key": "K"}],
    }
    out = redact_args(args)
    assert out["password"] == "<REDACTED:password>"
    assert out["headers"]["Authorization"] == "<REDACTED:authorization>"
    assert out["headers"]["Cookie"] == "<REDACTED:cookie>"
    assert out["nested"][0]["api_key"] == "<REDACTED:api_key>"


def test_redact_args_scrubs_secrets_inside_values() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_part"
    out = redact_args(
        {
            "body": "email=a@test.local&password=hunter2",
            "note": f"use Bearer TOPSECRET then {jwt}",
            "url": "https://u:p@example.com/x?token=QQQ",
        }
    )
    dumped = json.dumps(out)
    for secret in ("hunter2", "TOPSECRET", jwt, "u:p@", "QQQ"):
        assert secret not in dumped


def test_redact_args_returns_copy_and_keeps_benign_values() -> None:
    args = {"url": "https://example.com/api/orders/42", "method": "GET", "password": "x"}
    out = redact_args(args)
    assert args["password"] == "x"  # caller's args untouched: the tool runs with them
    assert out["url"] == "https://example.com/api/orders/42"
    assert out["method"] == "GET"


# Regression set from the adversarial re-review: every secret here leaked before.
_LEAK_PROBES: dict[str, object] = {
    "auth": "Basic dXNlcjpwYXNz",
    "X-Auth-Token": "LEAK_XAUTH",
    "api_token": "LEAK_APITOKEN",
    "auth_token": "LEAK_AUTHTOKEN",
    "client_secret": "LEAK_CLIENTSECRET",
    "private_key": "LEAK_PRIVKEY",
    "passwd": "LEAK_PASSWD",
    "pwd": "LEAK_PWD",
    "pass": "LEAK_PASS",
    "jwt": "LEAK_JWT",
    "otp": "LEAK_OTP",
    "PHPSESSID": "LEAK_PHPSESSID",
    "connect.sid": "LEAK_CONNECTSID",
    "x-amz-security-token": "LEAK_AMZ",
    "apiKey": "LEAK_CAMEL",
    "headers": [["Authorization", "Basic LEAK_LISTPAIR"]],
    "form": "username=a&passwd=LEAK_FORMPW",
    "json_body": '{"pass":"LEAK_JSONPASS"}',
    "cmd": "curl -u admin:LEAK_CURLPW https://example.com/",
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "hdr_line": "Authorization: Basic dXNlcjpMRUFLX0JBU0lD",
}


def test_redact_args_regression_probe_set() -> None:
    dumped = json.dumps(redact_args(dict(_LEAK_PROBES)))
    for leak in ("LEAK_", "dXNlcjpwYXNz", "dXNlcjpMRUFLX0JBU0lD", "AKIAIOSFODNN7EXAMPLE"):
        assert leak not in dumped, leak


def test_kv_redaction_keeps_the_rest_of_the_line() -> None:
    # Not valid JSON as a whole (trailing prose), so the text rules apply.
    out = redact_observation_text('{"user":"a","password":"X","otp":"1"} and more')
    assert out == '{"user":"a","password":"[REDACTED]","otp":"[REDACTED]"} and more'
    cmd = redact_observation_text('curl -H "X-Api-Key: K1" https://example.com/api/orders/42')
    assert "K1" not in cmd
    assert "https://example.com/api/orders/42" in cmd


def test_benign_text_is_not_redacted() -> None:
    benign = (
        "title: Basic Settings",
        "title: Basic iPhone Guide",
        "title: Negotiate 2024 contracts",
        "title: Reader's Digest - Home",
        "title: Digest of news",
        "server: nginx/1.25",
        "author: alice",
        "sort_key=3",
        "GET https://example.com/api/orders/42 -> 200 OK",
    )
    for text in benign:
        assert redact_observation_text(text) == text


def test_every_cookie_pair_is_redacted_not_just_the_first() -> None:
    for text in (
        "Cookie: _ga=GA1.2.3; wordpress_logged_in_abc=WPSECRET",
        "Set-Cookie: remember_web_59=LARAVEL; Path=/, wordpress_sec_x=WPSEC2",
        "Cookie: x=1; SSESS1a2b=DRUPALSEC",
    ):
        out = redact_observation_text(text)
        for secret in ("WPSECRET", "LARAVEL", "WPSEC2", "DRUPALSEC", "GA1.2.3"):
            assert secret not in out, (text, out)
    dumped = json.dumps(redact_args({"headers": ["Cookie: a=1; wp=LISTSTR"]}))
    assert "LISTSTR" not in dumped


def test_digest_nonce_and_response_are_redacted() -> None:
    line = 'Authorization: Digest username="admin", nonce="NONCEX", response="DIGRESP"'
    escaped = json.dumps({"raw": line})  # JSON-escaped quotes inside a string value
    for text in (line, escaped, line.replace("Authorization: ", "")):
        out = redact_observation_text(text)
        assert "NONCEX" not in out and "DIGRESP" not in out, out


def test_lowercase_compound_credential_keys() -> None:
    out = redact_observation_text("sessiontoken=ST1 authtoken=AT1 csrftoken=CT1 passcode=PC1")
    for secret in ("ST1", "AT1", "CT1", "PC1"):
        assert secret not in out


def test_redaction_is_idempotent() -> None:
    samples = [
        "Authorization: Bearer abc.DEF-123_xyz==",
        "Cookie: a=1; b=2",
        "curl --cookie sid=1 -u admin:pw https://example.com/x?token=t",
        '{"user":"a","password":"X"} and more',
        'Authorization: Digest username="a", response="r"',
        "title: Café Ñandú",
        # a JWT / AWS key used as a query KEY (URL scrubbing keeps keys)
        "https://e.com/?eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig=1",
        "https://e.com/?AKIAIOSFODNN7EXAMPLE=1",
        "'Authorization' => 'Bearer x',",
        "array('Cookie' => 'a=1; b=2')",
    ]
    for text in samples:
        once = redact_observation_text(text)
        assert redact_observation_text(once) == once, text


def test_unquoted_credential_values_with_spaces_are_fully_redacted() -> None:
    # Legal in YAML / .properties, exactly what an exposed config file looks like.
    for text in (
        "token: abc LEAK_S2",
        "password=hunter2 LEAK_S3",
        "password: correct horse LEAK_16",
        "spring.datasource.password=my secret LEAK_18",
    ):
        assert "LEAK" not in redact_observation_text(text), text


def test_escaped_quotes_do_not_end_a_quoted_credential() -> None:
    for text in ('password="a\\"b LEAK_X" x', 'x {"api_key":"k\\"LEAK_Y"} more'):
        out = redact_observation_text(text)
        assert "LEAK" not in out, (text, out)


def test_harmless_key_does_not_swallow_a_following_credential() -> None:
    out = redact_observation_text("user: alice password=LEAK_P tail")
    assert "LEAK_P" not in out
    assert "user: alice" in out


def test_query_and_cookie_lists_split_on_the_next_key() -> None:
    assert redact_observation_text("a=1&password=p w&b=2") == "a=1&password=[REDACTED]&b=2"
    # Separators INSIDE a credential (no key follows) do not end it.
    for text in ("password=p,LEAK_D x", "password: a;b&c LEAK_E"):
        assert "LEAK" not in redact_observation_text(text), text
    out = redact_observation_text('Cookie: "x"; wordpress_logged_in_a=LEAK_C')
    assert "LEAK_C" not in out


def test_json_redaction_keeps_non_ascii_text() -> None:
    assert "Café" in redact_observation_text('{"title": "Café", "password": "x"}')


def test_unquoted_values_survive_inner_quotes_and_brackets() -> None:
    # Generated passwords / .env dumps contain these characters.
    for text in (
        'password=abc"LEAK3',
        "password: p]ssLEAK2",
        "password=a]b]LEAK15",
        'password: correct "horse" LEAK4',
        'password: "a\\" LEAK40"',  # backslash-escaped quote followed by a space
        'api_key: abc\\"LEAK14',
        "DB_PASSWORD=aB3}xQLEAK1",
        '{"password": abc"LEAK17}',
        # doubled-quote escapes (YAML single-quoted, SQL) and quoted parts glued to a tail
        "password: 'Pa''ss LEAK1'",
        "near 'SET password='it''s LEAK5' WHERE id=1",
        'PASSWORD="abc"LEAK3',
        'secret: "abc"LEAK6',
        # PHP / Ruby / Perl '=>' separator
        "['password' => 'pa]ss-LEAK7', 'host' => 'db']",
        "array('password' => 'a;b=LEAK8')",
    ):
        out = redact_observation_text(text)
        assert "LEAK" not in out, (text, out)


def test_value_extent_respects_the_enclosing_structure() -> None:
    cases = {
        'curl -H "X-Api-Key: K1" https://example.com/x': "https://example.com/x",
        '{"q": "password=abc", "n": 1}': '"n": 1',
        "[token=abc] rest": "] rest",
        "{password: abc} rest": "} rest",
        'password="abc\nnext: visible"': "next: visible",
        "{ password: abc} rest": "} rest",
        'password=abc, "user": "bob"': '"user": "bob"',
        "['password' => 'abc', 'host' => 'db']": "'host' => 'db'",
        # a doubled quote is an escape, so the value ends at the real closing quote
        "near 'SET password='abc''s' WHERE id=1": " WHERE id=1",
        "array('password' => 'abc')": "')",
    }
    for text, tail in cases.items():
        out = redact_observation_text(text)
        assert tail in out, (text, out)
        assert "abc" not in out and "K1" not in out, (text, out)


def test_quoted_header_value_followed_by_comma_is_not_the_whole_value() -> None:
    for text in (
        'Cookie: "a=1", wordpress_logged_in_a=LEAK7',
        'Set-Cookie: "a=1", wp_x=LEAK8',
        'Authorization: "Basic x", LEAK16',
    ):
        assert "LEAK" not in redact_observation_text(text), text
    # JSON/dict style (quoted key): the quoted value IS the whole value, tail kept.
    out = redact_observation_text('"Cookie": "a=1; wp=x", "next": 1')
    assert out.endswith('"next": 1') and "wp=x" not in out


def test_hostile_inputs_are_redacted_in_linear_time() -> None:
    import time

    from bughunter.tools.parsers.http_response import parse_http_response

    # Sized so linear code takes milliseconds while a quadratic regression takes
    # seconds: the bound then fails fast instead of hanging the suite.
    for text in ("Digest " * 8_000, "Digest" + " " * 20_000, "Bearer" + " " * 20_000):
        started = time.perf_counter()
        redact_observation_text(text)
        assert time.perf_counter() - started < 0.5
    started = time.perf_counter()
    parse_http_response(
        status=200,
        reason="OK",
        headers={"Content-Type": "text/html"},
        body=b"<title>" + b"Weekly Digest " * 4_000 + b"</title>",
    )
    assert time.perf_counter() - started < 0.5


def test_credentials_after_a_token_in_a_url_are_still_redacted() -> None:
    # A JWT / AWS key marker must not end URL scrubbing early (OAuth callbacks, S3).
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart"
    for text in (
        f"Location: https://app.example/cb?id_token={jwt}&code=LEAK_CODE&state=LEAK_ST",
        "https://b.s3.amazonaws.com/f?AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&sig=LEAK_SIG",
        "https://e.com/a?x=1&AKIAIOSFODNN7EXAMPLE=LEAK_V",
    ):
        out = redact_observation_text(text)
        assert "LEAK" not in out and jwt not in out and "AKIA" not in out, (text, out)


def test_php_config_echoes_are_redacted() -> None:
    for text in (
        "define('DB_PASSWORD', 'LEAK17');",
        'define( "AUTH_KEY", "LEAK18" );',
        "$db['default']['password'] = 'LEAK9';",
        "$cfg['password'] = 'LEAK21';",
    ):
        out = redact_observation_text(text)
        assert "LEAK" not in out, (text, out)
    line = "define('DB_NAME', 'wp'); define('DB_PASSWORD', 'LEAK30'); define('DB_HOST', 'h');"
    out = redact_observation_text(line)
    assert "LEAK30" not in out
    assert "define('DB_NAME', 'wp');" in out and "define('DB_HOST', 'h');" in out


def test_values_starting_with_a_token_marker_are_still_fully_redacted() -> None:
    # The JWT/AWS pre-pass marker only covers the START of the value; the rest
    # (AKIA…:secret, curl --user AKIA…:secret for SigV4, <jwt>:secret) must go too.
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart"
    ak = "AKIAIOSFODNN7EXAMPLE"
    for text in (
        f"secret={ak}:LEAK1",
        f"curl --user {ak}:LEAK2 https://e.com",
        f"curl -u {ak}:LEAK3 x",
        f"X-Api-Key: {ak}:LEAK4",
        f"--password {ak}:LEAK5",
        f"token={jwt}:LEAK6",
        f"Authorization: {ak}:LEAK7",
        f"Cookie: aws={ak}:x; wordpress_logged_in_a=LEAK9",
        f"Cookie: {ak}; wp=LEAK10",  # header value STARTS with the marker
        # Bearer / Basic markers cover only the token, not what follows it
        "X-Auth-Token: Bearer abc:LEAK11",
        "access_token: Bearer abc LEAK12",
        "X-Upstream-Token: Bearer abc,LEAK13",
        "password=Basic Zm9vOmJhcg==:LEAK14",
    ):
        out = redact_observation_text(text)
        assert "LEAK" not in out and ak not in out and jwt not in out, (text, out)
    assert "LEAK" not in json.dumps(redact_args({"cmd": f"curl --user {ak}:LEAK8 x"}))


def test_a_redacted_value_is_not_redacted_twice_into_its_tail() -> None:
    # Keys found INSIDE an already-redacted value must be skipped (m.start() < pos).
    out = redact_observation_text("password=x {token: y} LEAK tail")
    assert out == "password=[REDACTED]"


def test_call_arguments_stop_at_the_closing_paren() -> None:
    assert redact_observation_text("hash('password', $x); echo $y;") == (
        "hash('password', [REDACTED]); echo $y;"
    )


def test_pathologically_nested_json_falls_back_to_text_rules() -> None:
    out = redact_observation_text("[" * 100_000)
    assert out == "[" * 100_000


def test_a_closer_inside_an_unquoted_value_does_not_end_it() -> None:
    # Lombok/Kotlin toString and Java Map.toString: the closer char is part of the secret.
    for text in (
        "User(password=Ab)9xLEAK, name=bob)",
        "{password=Ab}9xLEAK, user=bob}",
        "[token=Ab]LEAK]",
    ):
        out = redact_observation_text(text)
        assert "LEAK" not in out, (text, out)
    out = redact_observation_text("User(password=Ab)9x, name=bob)")
    assert out == "User(password=[REDACTED], name=bob)"


# --- field-level typed-placeholder redaction (P1 point 1) ---------------------


def test_redact_args_uses_typed_placeholders_and_keeps_ids() -> None:
    out = redact_args(
        {
            "endpoint": "/rest/basket/{id}",
            "id_self": 1,
            "id_other": 2,            # a manipulated IDOR id stays in clear
            "password": "hunter2",
            "headers": [["Authorization", "Bearer SEK"], ["X-Request-Id", "abc"]],
            "session_token": "ST",
            "note": "fetch id 124",
        }
    )
    assert out["id_self"] == 1 and out["id_other"] == 2
    assert out["endpoint"] == "/rest/basket/{id}"
    assert out["note"] == "fetch id 124"       # benign free text kept
    assert out["password"] == "<REDACTED:password>"
    assert out["session_token"] == "<REDACTED:session>"
    assert out["headers"][0] == ["Authorization", "<REDACTED:authorization>"]
    assert out["headers"][1] == ["X-Request-Id", "abc"]


def test_redact_args_is_the_only_redaction_and_preserves_structure() -> None:
    # Structure (keys, nesting, list shape) is preserved for fine-tuning.
    args = {"filter": {"status": "active", "id": 124}, "tokens": ["a", "b"]}
    out = redact_args(args)
    assert out == {"filter": {"status": "active", "id": 124}, "tokens": "<REDACTED:token>"}
