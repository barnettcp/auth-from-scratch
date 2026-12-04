"""
relying_party_server.py
========================
A minimal, educational Relying Party ("Lighthouse Notes" in this demo) -- the
role your own app (e.g. something running on your Raspberry Pi) plays when it
lets Okta, Auth0, or any OIDC provider handle login on its behalf.

Run this alongside idp_server.py (see part2-web-app/README.md).
This process listens on port 5002.

WHAT'S SIMPLIFIED HERE:
  - Plain HTTP on localhost, not HTTPS.
  - No PKCE, no token refresh, no persistent session after this demo ends.
  - The Identity Provider's public key is fetched fresh on every login, purely
    for clarity. A real client typically caches it and refreshes on a schedule
    or on key-rotation signals.
  - "client_id" is a fixed placeholder string -- no real client registration
    or client secret is used, since this demo's authorization code exchange
    doesn't require one (a real confidential client typically presents a
    client secret or a signed client assertion at the token endpoint).
  - Exchange tokens are bearer tokens; this demo does not implement DPoP or mTLS
    proof of possession.
"""

from __future__ import annotations

import json
import secrets
import time
import base64

import requests
from flask import Flask, request, redirect, render_template, session

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

from trace import decode_trace, encode_trace, add as trace_add
from jwt_helpers import verify_jwt

app = Flask(__name__)
# A real deployment loads this from a secret manager and keeps it stable
# across restarts. Here, a fresh random key each run is fine -- it only
# needs to survive for the lifetime of one login attempt.
app.secret_key = secrets.token_hex(32)

IDP_BASE_URL = "http://localhost:5001"
OUR_REDIRECT_URI = "http://localhost:5002/callback"
OUR_CLIENT_ID = "lighthouse-notes-demo"
TRUSTED_ISSUER = IDP_BASE_URL
TOOL_GATEWAY_AUDIENCE = "urn:lighthouse:tool-gateway"
ID_TOKEN_KID = "id-token-key"
ID_JAG_KID = "id-jag-key"
TOOL_TOKEN_KID = "tool-token-key"

RESOURCE_CHOICES = ["team-alpha", "team-beta"]

TOOL_ORDER = [
    ("read_note", "team-alpha"),
    ("write_note", "team-alpha"),
    ("delete_note", "team-alpha"),
    ("deploy_release", "team-alpha"),
    ("read_note", "team-beta"),
    ("write_note", "team-beta"),
]


def b64url_decode(s: str) -> bytes:
    padding_needed = 4 - (len(s) % 4)
    if padding_needed != 4:
        s += "=" * padding_needed
    return base64.urlsafe_b64decode(s)


def build_policy_checks(username: str, selected_resource: str | None = None) -> list[dict]:
    rows = []
    resources = [selected_resource] if selected_resource else RESOURCE_CHOICES
    for resource in resources:
        for tool in ["read_note", "write_note", "delete_note", "deploy_release"]:
            try:
                response = requests.post(
                    f"{IDP_BASE_URL}/policy/evaluate",
                    json={"subject": username, "tool": tool, "resource": resource},
                    timeout=5,
                )
                response.raise_for_status()
                decision = response.json()
            except Exception:
                decision = {
                    "effect": "deny",
                    "reason": "Policy preview unavailable; deny by default.",
                    "matched_rule_ids": [],
                }
            allowed = decision["effect"] == "allow"
            reason = decision["reason"]
            rows.append({
                "tool": tool,
                "resource": resource,
                "allowed": allowed,
                "reason": reason,
            })
    return rows


def get_selected_resource() -> str:
    resource = request.args.get("resource", session.get("selected_resource", RESOURCE_CHOICES[0]))
    if resource not in RESOURCE_CHOICES:
        resource = RESOURCE_CHOICES[0]
    session["selected_resource"] = resource
    return resource


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login")
def login():
    """Starts the flow: remember a random 'state' value, then send the
    browser to the Identity Provider's authorization endpoint."""
    state = secrets.token_urlsafe(16)
    session["expected_state"] = state

    trace = trace_add(
        [], "app", "➡️",
        "Lighthouse Notes is redirecting your browser to Aegis ID, with a random "
        "'state' value it will check when you come back (this defends against "
        "cross-site request forgery).",
    )

    params = {
        "client_id": OUR_CLIENT_ID,
        "redirect_uri": OUR_REDIRECT_URI,
        "state": state,
        "trace": encode_trace(trace),
    }
    query = "&".join(f"{k}={requests.utils.quote(v)}" for k, v in params.items())
    return redirect(f"{IDP_BASE_URL}/authorize?{query}")


@app.route("/callback")
def callback():
    """The Identity Provider redirects the browser back here with an
    authorization code after a successful login."""
    code = request.args.get("code", "")
    returned_state = request.args.get("state", "")
    trace = decode_trace(request.args.get("trace"))

    expected_state = session.pop("expected_state", None)
    if not expected_state or expected_state != returned_state:
        trace = trace_add(trace, "app", "⛔", "State value did NOT match -- rejecting this login attempt.")
        return render_template("error.html", message="State mismatch. This login attempt was rejected for your protection.", trace=trace)

    trace = trace_add(
        trace, "app", "🔒",
        "State value matched what we sent -- this really is a response to our own request.",
    )

    # --- Server-to-server exchange: the browser is not involved in this call. ---
    trace = trace_add(
        trace, "app", "📡",
        "Contacting Aegis ID directly (server-to-server) to exchange the code for a signed token.",
    )
    try:
        token_response = requests.post(
            f"{IDP_BASE_URL}/token",
            json={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": OUR_REDIRECT_URI,
                "client_id": OUR_CLIENT_ID,
            },
            timeout=5,
        )
        token_response.raise_for_status()
        token_data = token_response.json()
        id_token = token_data["id_token"]
        id_jag = token_data["id_jag"]
    except Exception as exc:
        trace = trace_add(trace, "app", "⛔", f"Token exchange failed: {exc}")
        return render_template("error.html", message="Could not exchange the authorization code for a token.", trace=trace)

    trace = trace_add(trace, "app", "🎟️", "Received a signed identity token (a JWT) from Aegis ID.")

    # --- Fetch the IdP's public key and verify the token ourselves. ---
    trace = trace_add(trace, "app", "🔍", "Fetching Aegis ID's public key so we can verify the token independently.")
    try:
        jwks_response = requests.get(f"{IDP_BASE_URL}/jwks", timeout=5)
        jwks_response.raise_for_status()
        jwks = jwks_response.json()
        public_pem = jwks["public_key_pem"]
        public_key = serialization.load_pem_public_key(public_pem.encode())
        id_jag_public_key = serialization.load_pem_public_key(jwks["id_jag_public_key_pem"].encode())
        tool_public_key = serialization.load_pem_public_key(jwks["tool_public_key_pem"].encode())
    except Exception as exc:
        trace = trace_add(trace, "app", "⛔", f"Could not fetch or parse Aegis ID's public key: {exc}")
        return render_template("error.html", message="Could not retrieve the identity provider's public key.", trace=trace)

    try:
        header_b64, payload_b64, sig_b64 = id_token.split(".")
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))

        if header.get("alg") != "RS256":
            raise ValueError(f"Unexpected algorithm: {header.get('alg')!r}")
        if header.get("kid") != ID_TOKEN_KID:
            raise ValueError(f"Unexpected key ID: {header.get('kid')!r}")

        signing_input = f"{header_b64}.{payload_b64}".encode()
        public_key.verify(b64url_decode(sig_b64), signing_input, padding.PKCS1v15(), hashes.SHA256())

        if payload.get("exp", 0) < time.time():
            raise ValueError("Token has expired")
        if payload.get("iss") != TRUSTED_ISSUER:
            raise ValueError(f"Untrusted issuer: {payload.get('iss')!r}")

    except Exception as exc:
        trace = trace_add(trace, "app", "⛔", f"Token verification FAILED: {exc}")
        return render_template("error.html", message="This token failed verification and was rejected.", trace=trace)

    trace = trace_add(
        trace, "app", "🔏",
        "Signature verified with Aegis ID's public key. This token genuinely came from Aegis ID and was not altered.",
    )

    try:
        jag_claims = verify_jwt(
            id_jag,
            id_jag_public_key,
            issuer=TRUSTED_ISSUER,
            audiences={OUR_CLIENT_ID},
            subject=payload.get("sub"),
            key_id=ID_JAG_KID,
        )
    except Exception as exc:
        trace = trace_add(trace, "app", "⛔", f"ID-JAG verification FAILED: {exc}")
        return render_template("error.html", message="This ID-JAG failed verification and was rejected.", trace=trace)

    trace = trace_add(
        trace, "app", "🪪",
        "Verified the separate ID-JAG signature and audience; it is ready for downstream token exchange.",
    )
    trace = trace_add(trace, "app", "🟢", f"Session established for {payload.get('name')}. Login complete.")

    session["claims"] = payload
    session["jag_claims"] = jag_claims
    session["raw_id_jag"] = id_jag
    session["raw_token"] = id_token
    session["tool_public_key_pem"] = jwks["tool_public_key_pem"]
    session["authenticated"] = True
    session["trace"] = trace
    trace = trace_add(
        trace, "app", "🛡️",
        f"Evaluating authorization policy for {payload.get('sub')} before any tool call is permitted.",
    )
    session["trace"] = trace
    session["selected_resource"] = RESOURCE_CHOICES[0]
    return redirect(f"/welcome?resource={RESOURCE_CHOICES[0]}")


@app.route("/welcome")
def welcome():
    if not session.get("authenticated"):
        return redirect("/")

    username = session["claims"].get("sub")
    selected_resource = get_selected_resource()
    trace = session.get("trace", [])
    policy_checks = build_policy_checks(username, selected_resource=selected_resource)
    return render_template(
        "welcome.html",
        claims=session["claims"],
        raw_token=session.get("raw_token"),
        trace=trace,
        policy_checks=policy_checks,
        user_roles=session["jag_claims"].get("roles", []),
        raw_id_jag=session.get("raw_id_jag"),
        jag_claims=session["jag_claims"],
        resource_choices=RESOURCE_CHOICES,
        selected_resource=selected_resource,
    )


@app.route("/tool/<tool>")
def invoke_tool(tool: str):
    if not session.get("authenticated"):
        return redirect("/")

    resource = request.args.get("resource", "team-alpha")
    username = session["claims"].get("sub")
    trace = session.get("trace", [])
    raw_tool_token = None
    tool_claims = None
    exchange_detail = "No exchanged token was issued."

    if tool not in {"read_note", "write_note", "delete_note", "deploy_release"}:
        trace = trace_add(
            trace, "app", "⛔",
            f"Unknown tool '{tool}' was rejected before exchange.",
        )
        session["trace"] = trace
        return render_template(
            "tool_result.html",
            tool=tool,
            resource=resource,
            allowed=False,
            status="denied",
            message="Tool call denied. Unknown tool.",
            trace=trace,
            username=username,
            raw_tool_token=None,
            tool_claims=None,
            exchange_detail="No exchanged token was requested.",
        )

    if resource not in RESOURCE_CHOICES:
        trace = trace_add(trace, "app", "⛔", f"Unknown resource '{resource}' was rejected before exchange.")
        session["trace"] = trace
        return render_template(
            "tool_result.html",
            tool=tool,
            resource=resource,
            allowed=False,
            status="denied",
            message="Tool call denied. Unknown resource.",
            trace=trace,
            username=username,
            raw_tool_token=None,
            tool_claims=None,
            exchange_detail="No exchanged token was requested.",
        )

    trace = trace_add(
        trace, "app", "📡",
        f"Exchanging the ID-JAG for a tool access token scoped to {tool} on {resource}.",
    )
    try:
        exchange_response = requests.post(
            f"{IDP_BASE_URL}/token",
            json={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": session["raw_id_jag"],
                "subject_token_type": "urn:example:oauth:token-type:id-jag",
                "requested_token_type": "urn:example:oauth:token-type:tool-access-token",
                "audience": TOOL_GATEWAY_AUDIENCE,
                "resource": resource,
                "scope": f"tool:{tool}",
                "client_id": OUR_CLIENT_ID,
            },
            timeout=5,
        )
        exchange_payload = exchange_response.json()
        if exchange_response.status_code >= 400:
            raise ValueError(exchange_payload.get("detail", exchange_payload.get("error", "Exchange denied")))
        raw_tool_token = exchange_payload["access_token"]
    except Exception as exc:
        trace = trace_add(
            trace, "app", "⛔",
            f"Token exchange denied: {exc}",
        )
        exchange_detail = str(exc)
        allowed = False
        message = f"Tool call denied. The authorization service did not issue a token."
        status = "denied"
    else:
        try:
            tool_public_key = serialization.load_pem_public_key(
                session["tool_public_key_pem"].encode()
            )
            tool_claims = verify_jwt(
                raw_tool_token,
                tool_public_key,
                issuer=TRUSTED_ISSUER,
                audiences={TOOL_GATEWAY_AUDIENCE},
                subject=username,
                key_id=TOOL_TOKEN_KID,
            )
            details = tool_claims.get("authorization_details", [])
            granted = any(
                detail.get("type") == "tool_action"
                and detail.get("tool") == tool
                and detail.get("resource") == resource
                and detail.get("effect") == "allow"
                for detail in details
            )
            if not granted:
                raise ValueError("Exchanged token does not grant the requested tool and resource.")
        except Exception as exc:
            trace = trace_add(trace, "app", "⛔", f"Tool token verification FAILED: {exc}")
            exchange_detail = str(exc)
            allowed = False
            message = "Tool call denied. The exchanged token failed validation."
            status = "denied"
        else:
            trace = trace_add(
                trace,
                "app",
                "✅",
                f"Tool token verified; its authorization_details grant {tool} on {resource}.",
            )
            exchange_detail = "The authorization service issued and signed a scoped tool token."
            allowed = True
            message = f"Tool call allowed. {tool} executed on {resource}."
            status = "allowed"

    session["trace"] = trace
    return render_template(
        "tool_result.html",
        tool=tool,
        resource=resource,
        allowed=allowed,
        status=status,
        message=message,
        trace=trace,
        username=username,
        raw_tool_token=raw_tool_token,
        tool_claims=tool_claims,
        exchange_detail=exchange_detail,
    )


if __name__ == "__main__":
    print(f"Lighthouse Notes (toy Relying Party) running at {OUR_REDIRECT_URI.rsplit('/', 1)[0]}")
    print(f"Expecting Aegis ID to be running at {IDP_BASE_URL}")
    app.run(port=5002, debug=True)
