"""
idp_server.py
=============
A minimal, educational Identity Provider ("Aegis ID" in this demo). Stands in
for the role Okta, Auth0, or any OIDC-compliant provider plays in a real
system: it owns user credentials, authenticates users, and issues signed
tokens -- but never hands its private key or a user's password to anyone.

Run this alongside relying_party_server.py (see part2-web-app/README.md).
This process listens on port 5001.

WHAT'S SIMPLIFIED HERE (read this before assuming any of it is production-safe):
  - Runs over plain HTTP on localhost, not HTTPS. Real deployments require TLS.
  - Four hardcoded demo users, stored in memory. A real IdP uses a persistent,
    access-controlled user store.
  - No PKCE, no nonce replay protection, no consent screen, no refresh tokens,
    no rate limiting on login attempts.
  - Replay protection below is illustrative and in-memory, not a distributed or
    persistent replay cache. Denial auditing is also in-memory.
  - Token exchange uses toy URNs and does not implement a production ID-JAG profile.
  - The signing key is generated fresh every time this script starts, and
    lives only in memory. A real IdP's signing key is a long-lived, carefully
    protected secret (often held in a hardware security module).
  - The "trace" data threaded through this app is a teaching aid, not part of
    any real protocol.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
import threading

from flask import Flask, request, redirect, render_template, jsonify

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

import base64
from trace import decode_trace, encode_trace, add as trace_add
from jwt_helpers import public_key_pem, rsa_public_jwk, sign_jwt, verify_jwt
from policy_engine import load_policy, evaluate

app = Flask(__name__)

ISSUER_URL = "http://localhost:5001"

# ---------------------------------------------------------------------------
# Signing key -- generated once when the server starts. This is the single
# most important secret in the whole demo: everything downstream trusts
# tokens BECAUSE only this process can produce a valid signature with it.
# (See part1-foundations/04_digital_signatures.ipynb for the underlying idea.)
# ---------------------------------------------------------------------------
_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_public_key = _private_key.public_key()
_public_pem = _public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("ascii")

ID_TOKEN_KID = "id-token-key"
ID_JAG_KID = "id-jag-key"
TOOL_TOKEN_KID = "tool-token-key"

# Separate toy keys make the ID-JAG and downstream tool token roles visible.
# A real deployment would publish these with distinct kid values and rotations.
_jag_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_jag_public_key = _jag_private_key.public_key()
_tool_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_tool_public_key = _tool_private_key.public_key()

TOOL_GATEWAY_AUDIENCE = "urn:lighthouse:tool-gateway"
POLICY = load_policy(os.path.join(os.path.dirname(__file__), "policy", "policy.json"))
USED_EXCHANGE_REQUESTS: set[tuple[str, str, str, str, str]] = set()
DENIAL_AUDIT_LOG: list[dict] = []
AUDIT_LOCK = threading.Lock()
USER_ROLES = {
    "alice": ["reader"],
    "bob": ["editor"],
    "charlie": [],
    "admin": ["admin"],
}


# ---------------------------------------------------------------------------
# A tiny in-memory user directory. Passwords are salted and hashed exactly as
# in part1-foundations/03_hashing.ipynb -- never stored in plaintext, even
# in a throwaway demo.
# ---------------------------------------------------------------------------
def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def _make_user(password: str, name: str, email: str) -> dict:
    salt = os.urandom(16)
    return {"salt": salt, "hash": _hash_password(password, salt), "name": name, "email": email}


USERS = {
    "alice": _make_user("correct-horse-battery-staple", "Alice Example", "alice@example.com"),
    "bob": _make_user("hunter2-but-better", "Bob Example", "bob@example.com"),
    "charlie": _make_user("charlie-demo-password", "Charlie Example", "charlie@example.com"),
    "admin": _make_user("admin-demo-password", "Admin Example", "admin@example.com"),
}


def check_credentials(username: str, password: str) -> bool:
    user = USERS.get(username)
    if not user:
        return False
    return _hash_password(password, user["salt"]) == user["hash"]


def record_denial(error: str, detail: str, **context: object) -> dict:
    record = {
        "timestamp": int(time.time()),
        "error": error,
        "detail": detail,
        **context,
    }
    with AUDIT_LOCK:
        DENIAL_AUDIT_LOG.append(record)
        if len(DENIAL_AUDIT_LOG) > 200:
            del DENIAL_AUDIT_LOG[:-200]
    app.logger.warning("Authorization denial: %s", record)
    return record


# ---------------------------------------------------------------------------
# Authorization codes: short-lived, single-use tokens that stand between a
# successful login and an actual signed identity token. Handing the browser
# only a CODE (not the final token) means the final token exchange can happen
# server-to-server, over a channel the browser never sees.
# ---------------------------------------------------------------------------
PENDING_CODES: dict[str, dict] = {}


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_id_token(username: str) -> str:
    user = USERS[username]
    now = int(time.time())
    payload = {
        "iss": ISSUER_URL,
        "sub": username,
        "name": user["name"],
        "email": user["email"],
        "iat": now,
        "exp": now + 3600,
    }
    return sign_jwt(_private_key, ISSUER_URL, payload, ID_TOKEN_KID)


def issue_id_jag(username: str, audience: str) -> str:
    user = USERS[username]
    now = int(time.time())
    payload = {
        "iss": ISSUER_URL,
        "aud": audience,
        "sub": username,
        "name": user["name"],
        "email": user["email"],
        "roles": USER_ROLES.get(username, []),
        "jti": secrets.token_urlsafe(16),
        "iat": now,
        "exp": now + 300,
    }
    return sign_jwt(_jag_private_key, ISSUER_URL, payload, ID_JAG_KID)


def issue_tool_token(username: str, client_id: str, audience: str, resource: str, tool: str) -> str:
    now = int(time.time())
    payload = {
        "iss": ISSUER_URL,
        "aud": audience,
        "sub": username,
        "azp": client_id,
        "delegation": {
            "client": client_id,
            "subject": username,
            "resource": resource,
        },
        "authorization_details": [
            {
                "type": "tool_action",
                "tool": tool,
                "resource": resource,
                "effect": "allow",
            }
        ],
        "jti": secrets.token_urlsafe(16),
        "iat": now,
        "exp": now + 600,
    }
    return sign_jwt(_tool_private_key, ISSUER_URL, payload, TOOL_TOKEN_KID)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("idp_home.html", issuer_url=ISSUER_URL, users=USERS.keys())


@app.route("/authorize")
def authorize():
    """
    The browser lands here after the Relying Party redirects it, carrying
    client_id / redirect_uri / state as query parameters -- this mirrors a
    real OIDC 'authorization request'.
    """
    client_id = request.args.get("client_id", "")
    redirect_uri = request.args.get("redirect_uri", "")
    state = request.args.get("state", "")
    trace = decode_trace(request.args.get("trace"))

    trace = trace_add(
        trace, "idp", "🪪",
        "Aegis ID received an authorization request and is presenting a login form.",
    )

    return render_template(
        "login.html",
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        trace_b64=encode_trace(trace),
        trace=trace,
        error=None,
    )


@app.route("/authorize/login", methods=["POST"])
def authorize_login():
    """Handles the submitted login form and, on success, redirects back to the
    Relying Party with a one-time authorization code."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    redirect_uri = request.form.get("redirect_uri", "")
    state = request.form.get("state", "")
    client_id = request.form.get("client_id", "")
    trace = decode_trace(request.form.get("trace_b64"))

    if not check_credentials(username, password):
        trace = trace_add(trace, "idp", "⛔", f"Login failed for '{username}' -- incorrect credentials.")
        return render_template(
            "login.html",
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            trace_b64=encode_trace(trace),
            trace=trace,
            error="Incorrect username or password.",
        )

    trace = trace_add(
        trace, "idp", "✅",
        f"Credentials for '{username}' verified against the salted, hashed user directory.",
    )

    code = secrets.token_urlsafe(24)
    PENDING_CODES[code] = {
        "username": username,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "expires": time.time() + 60,
        "used": False,
    }

    trace = trace_add(
        trace, "idp", "🎫",
        "Issued a short-lived, single-use authorization code (not the identity token itself).",
    )
    trace = trace_add(
        trace, "idp", "➡️",
        "Redirecting the browser back to the app with that code and the original state value.",
    )

    if not redirect_uri:
        return "Missing redirect_uri", 400

    separator = "&" if "?" in redirect_uri else "?"
    target = f"{redirect_uri}{separator}code={code}&state={state}&trace={encode_trace(trace)}"
    return redirect(target)


@app.route("/token", methods=["POST"])
def token():
    """
    The toy token endpoint has two modes:
    1. Authorization-code redemption for login.
    2. RFC 8693-style exchange of an ID-JAG for a tool access token.
    """
    data = request.get_json(silent=True) or request.form
    grant_type = data.get("grant_type", "")

    if grant_type == "urn:ietf:params:oauth:grant-type:token-exchange":
        subject_token = data.get("subject_token", "")
        subject_token_type = data.get("subject_token_type", "")
        requested_token_type = data.get("requested_token_type", "")
        audience = data.get("audience", "")
        resource = data.get("resource", "")
        scope = data.get("scope", "")
        tool = scope.removeprefix("tool:")
        client_id = data.get("client_id", "")

        if subject_token_type != "urn:example:oauth:token-type:id-jag":
            record_denial(
                "unsupported_subject_token_type",
                "The subject token type is not supported.",
                grant_type=grant_type,
                client_id=client_id,
            )
            return jsonify({"error": "unsupported_subject_token_type"}), 400
        if requested_token_type != "urn:example:oauth:token-type:tool-access-token":
            record_denial(
                "unsupported_requested_token_type",
                "The requested token type is not supported.",
                grant_type=grant_type,
                client_id=client_id,
            )
            return jsonify({"error": "unsupported_requested_token_type"}), 400
        if audience != TOOL_GATEWAY_AUDIENCE:
            record_denial(
                "invalid_target",
                "Unknown tool gateway audience.",
                audience=audience,
                resource=resource,
                tool=tool,
            )
            return jsonify({"error": "invalid_target", "detail": "Unknown tool gateway audience."}), 400
        if client_id != "lighthouse-notes-demo":
            record_denial("invalid_client", "Unknown exchange client.", client_id=client_id)
            return jsonify({"error": "invalid_client"}), 400
        if resource not in {"team-alpha", "team-beta"}:
            record_denial("invalid_target", "Unknown resource.", resource=resource)
            return jsonify({"error": "invalid_target", "detail": "Unknown resource."}), 400
        if tool not in {"read_note", "write_note", "delete_note", "deploy_release"}:
            record_denial("invalid_target", "Unknown tool.", tool=tool)
            return jsonify({"error": "invalid_target", "detail": "Unknown tool."}), 400

        try:
            jag_claims = verify_jwt(
                subject_token,
                _jag_public_key,
                issuer=ISSUER_URL,
                audiences={"lighthouse-notes-demo"},
                key_id=ID_JAG_KID,
            )
        except Exception as exc:
            record_denial(
                "invalid_grant",
                str(exc),
                client_id=client_id,
                audience=audience,
                resource=resource,
                tool=tool,
            )
            return jsonify({"error": "invalid_grant", "detail": str(exc)}), 400

        username = jag_claims.get("sub")
        if username not in USERS:
            record_denial(
                "invalid_grant",
                "Unknown subject.",
                subject=username,
                client_id=client_id,
            )
            return jsonify({"error": "invalid_grant", "detail": "Unknown subject."}), 400

        jti = jag_claims.get("jti")
        if not isinstance(jti, str) or not jti:
            record_denial(
                "invalid_grant",
                "ID-JAG is missing jti.",
                subject=username,
            )
            return jsonify({"error": "invalid_grant", "detail": "ID-JAG is missing jti."}), 400

        replay_key = (jti, audience, resource, tool, client_id)
        with AUDIT_LOCK:
            if replay_key in USED_EXCHANGE_REQUESTS:
                replay = True
            else:
                USED_EXCHANGE_REQUESTS.add(replay_key)
                replay = False
        if replay:
            record_denial(
                "invalid_grant",
                "This exact ID-JAG exchange request was already processed.",
                subject=username,
                jti=jti,
                client_id=client_id,
                audience=audience,
                resource=resource,
                tool=tool,
            )
            return jsonify({
                "error": "invalid_grant",
                "detail": "This exact ID-JAG exchange request was already processed.",
            }), 400

        decision = evaluate(POLICY, {
            "subject": username,
            "roles": jag_claims.get("roles", []),
            "client": client_id,
            "audience": audience,
            "tool": tool,
            "resource": resource,
            "action": "invoke",
        })
        if decision["effect"] != "allow":
            record_denial(
                "access_denied",
                decision["reason"],
                subject=username,
                jti=jti,
                client_id=client_id,
                audience=audience,
                resource=resource,
                tool=tool,
                matched_rule_ids=decision["matched_rule_ids"],
            )
            return jsonify({
                "error": "access_denied",
                "detail": decision["reason"],
                "matched_rule_ids": decision["matched_rule_ids"],
            }), 403

        tool_token = issue_tool_token(username, client_id, audience, resource, tool)
        return jsonify({
            "issued_token_type": "urn:example:oauth:token-type:tool-access-token",
            "access_token": tool_token,
            "token_type": "Bearer",
            "expires_in": 600,
        })

    code = data.get("code", "")
    client_id = data.get("client_id", "")
    redirect_uri = data.get("redirect_uri", "")

    if grant_type != "authorization_code":
        record_denial(
            "unsupported_grant_type",
            "The authorization-code grant type is required for this branch.",
            grant_type=grant_type,
            client_id=client_id,
        )
        return jsonify({
            "error": "unsupported_grant_type",
            "detail": "Only authorization_code and RFC 8693-style token exchange are supported.",
        }), 400

    entry = PENDING_CODES.get(code)
    if entry is None or entry["used"]:
        return jsonify({"error": "invalid_grant", "detail": "Unknown or already-used authorization code."}), 400
    if entry["expires"] < time.time():
        return jsonify({"error": "invalid_grant", "detail": "Authorization code expired."}), 400
    if client_id and entry["client_id"] != client_id:
        return jsonify({"error": "invalid_grant", "detail": "Authorization code was issued to another client."}), 400
    if redirect_uri and entry["redirect_uri"] != redirect_uri:
        return jsonify({"error": "invalid_grant", "detail": "Redirect URI does not match."}), 400

    entry["used"] = True
    id_token = issue_id_token(entry["username"])
    id_jag = issue_id_jag(entry["username"], entry["client_id"])
    return jsonify({
        "id_token": id_token,
        "id_jag": id_jag,
        "token_type": "Bearer",
        "expires_in": 300,
    })


@app.route("/policy/evaluate", methods=["POST"])
def policy_evaluate():
    """Preview policy decisions for the teaching UI. It is not used for tool execution."""
    data = request.get_json(silent=True) or request.form
    username = data.get("subject", "")
    resource = data.get("resource", "")
    tool = data.get("tool", "")
    if username not in USERS:
        return jsonify({"effect": "deny", "reason": "Unknown subject", "matched_rule_ids": []})
    decision = evaluate(POLICY, {
        "subject": username,
        "roles": USER_ROLES.get(username, []),
        "client": "lighthouse-notes-demo",
        "audience": TOOL_GATEWAY_AUDIENCE,
        "tool": tool,
        "resource": resource,
        "action": "invoke",
    })
    return jsonify(decision)


@app.route("/audit/denials")
def audit_denials():
    """Returns the bounded in-memory teaching audit log, never a persistent log."""
    with AUDIT_LOCK:
        return jsonify({"denials": list(reversed(DENIAL_AUDIT_LOG))})


@app.route("/jwks")
def jwks():
    """
    A simplified stand-in for a real OIDC provider's JWKS (JSON Web Key Set)
    endpoint. Real providers publish keys in a structured JWK format so
    multiple key types and rotations can be described; here we simply publish
    the PEM-encoded public key directly, since the goal is to show the
    PRINCIPLE (public keys are meant to be published) rather than reproduce
    the full JWK specification.
    """
    return jsonify({
        "issuer": ISSUER_URL,
        "public_key_pem": _public_pem,
        "id_jag_public_key_pem": public_key_pem(_jag_public_key),
        "tool_public_key_pem": public_key_pem(_tool_public_key),
        "keys": [
            rsa_public_jwk(_public_key, key_id=ID_TOKEN_KID),
            rsa_public_jwk(_jag_public_key, key_id=ID_JAG_KID),
            rsa_public_jwk(_tool_public_key, key_id=TOOL_TOKEN_KID),
        ],
    })


if __name__ == "__main__":
    print(f"Aegis ID (toy Identity Provider) running at {ISSUER_URL}")
    print(
        "Demo users: alice / correct-horse-battery-staple, "
        "bob / hunter2-but-better, charlie / charlie-demo-password, "
        "admin / admin-demo-password"
    )
    app.run(port=5001, debug=True)
