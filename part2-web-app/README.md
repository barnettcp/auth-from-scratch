# Part 2 — The Toy Web App

Two small Flask servers, playing the two roles in an SSO login:

- **`idp_server.py`** — "Aegis ID," the toy Identity Provider (stands in for
  Okta/Auth0). Runs on port **5001**.
- **`relying_party_server.py`** — "Lighthouse Notes," the toy Relying Party
  (stands in for your own app). Runs on port **5002**.

They talk to each other exactly the way a real app and a real Identity
Provider do: the browser bounces between them, while the actual token
exchange happens directly between the two servers, out of the browser's
view.

## Running it

You'll need two terminal windows/tabs, both from the `part2-web-app/`
directory, with dependencies installed (`pip install -r ../requirements.txt`
from here, or `pip install -r requirements.txt` from the repo root).

**Terminal 1:**
```bash
python3 idp_server.py
```

**Terminal 2:**
```bash
python3 relying_party_server.py
```

Then open **http://localhost:5002/** in your browser and click "Continue
with Aegis ID."

Demo accounts (shown on the login page too):

| Username | Password |
|---|---|
| `alice` | `correct-horse-battery-staple` |
| `bob` | `hunter2-but-better` |
| `charlie` | `charlie-demo-password` |
| `admin` | `admin-demo-password` |

## What to watch for

As you click through, a live trace panel narrates each step in real time —
including which cryptographic operation is happening and why. Specifically,
watch for:

1. Lighthouse Notes redirects you to Aegis ID with a random `state` value.
2. Aegis ID asks for your password directly — Lighthouse Notes never sees it.
3. After a successful login, Aegis ID redirects you back with a short-lived,
   single-use **authorization code** (not a token yet).
4. Lighthouse Notes' *server* — not your browser — exchanges that code for a
   signed identity token, by calling Aegis ID directly.
5. Lighthouse Notes fetches Aegis ID's *public* key and verifies the token's
   signature itself, without needing to ask Aegis ID "is this real?"
6. Only after that verification succeeds does the app consider you logged in.
7. The app exchanges the ID-JAG for a scoped tool access token when policy
   allows the requested action. This is the identity-vs-authorization boundary.

Try breaking it, too: stop the IdP server mid-flow, or start a login and let
more than 60 seconds pass before submitting the form (authorization codes
expire) — you should see a clear rejection, not a silent failure.

## ID-JAG and token exchange demonstration

The app now adds an RFC 8693-style, server-to-server exchange after login:

1. Aegis ID issues a short-lived, signed ID-JAG for Lighthouse Notes.
2. Lighthouse Notes presents the ID-JAG to Aegis ID's `/token` endpoint.
3. The exchange request names the downstream tool gateway audience, resource,
   and tool scope.
4. Aegis ID evaluates a deny-by-default JSON policy.
5. When allowed, Aegis ID issues a separate, signed tool access token.
6. Lighthouse Notes independently verifies the tool token and its exact
   `authorization_details` before displaying a successful tool call.

The `/jwks` endpoint publishes separate `kid` values for the ID token, ID-JAG,
and tool access token. Lighthouse Notes validates the matching key ID and
rejects tokens signed by or labeled with an unexpected key.

The exchange endpoint tracks exact repeated `(jti, audience, resource, tool,
client)` requests in a bounded in-memory cache and rejects replayed exchanges.
Different tool/resource requests may still use the same JAG until it expires.
The demo also keeps a bounded in-memory denial audit log and exposes it at
`/audit/denials`; this is teaching observability, not persistent security
logging.

## Tests

Run the policy, protocol, and live HTTP end-to-end tests from the repository root:

```bash
python -m unittest discover -s part2-web-app/tests -p "test_*.py" -v
```

The end-to-end tests start both Flask applications on temporary local ports,
complete authorization-code login redirects, exchange the ID-JAG, and verify
allowed and denied tool outcomes. They use HTTP requests rather than an external
browser automation dependency.

The policy is in [`policy/policy.json`](policy/policy.json) and is evaluated by
[`policy_engine.py`](policy_engine.py). The Flask route does not decide
authorization by looking up a Python dictionary.

The implementation uses toy URNs for ID-JAG and tool access token types. It
demonstrates the RFC 8693 message shape and trust chain, but is not a complete
RFC 8693 implementation and should not be deployed as one.

## Authorization after login

Once the user is verified, the app asks a second question: "can this subject
invoke this tool on this resource?"

This demo intentionally keeps it simple. The identity token proves who the user
is; the policy engine decides whether that identity may call a tool, and the
authorization service expresses an allow decision in a signed tool access token.
Examples in the demo include:

- `alice` can read notes but cannot delete them
- `bob` can read and write notes
- `admin` is allowed to do more than ordinary users

## Production hardening roadmap

This repository intentionally stops at an illustrative trust chain. A
production implementation would add these concerns in separate, well-defined
phases rather than treating them as optional refinements:

1. **Transport and browser security:** HTTPS/TLS everywhere, secure cookie
   settings, CSRF protection, PKCE, nonce validation, and consent.
2. **Client authentication:** registered clients, client secrets or signed
   assertions, redirect allowlists, and token-endpoint authentication.
3. **Key management:** stable signing keys in a vault or HSM, `kid`-based
   key selection, JWKS caching, and tested rotation/revocation.
4. **Replay and lifecycle controls:** persistent replay caches, revocation,
   refresh-token handling, bounded clocks, and distributed caches for multiple
   application instances.
5. **Proof of possession:** DPoP or mTLS for the exchanged token, when bearer
   tokens are not an acceptable risk.
6. **Policy architecture:** an external policy engine or tested policy service,
   explicit audit requirements, deny-overrides behavior, and policy simulation.
7. **Token interoperability:** exact ID-JAG and token-type standards URNs,
   formal claim validation, and standards-compliant RFC 8693 request/response
   encoding.
8. **Operational security:** token introspection or a resource-server
   trust distribution, persistent access-controlled logging, rate limiting,
   secret rotation, monitoring, and alerting.

Each phase should have its own tests and threat model. Proof of possession,
for example, should not be described as “just more claims” because it changes
the token-validation and key-management protocol.

This is the same basic pattern used by real tool gateways, internal APIs, and
agent access layers: identify the caller, check policy, and allow or reject the
action at the boundary.

## Why this matters conceptually

Authentication and authorization are related, but they are not the same thing:

- Authentication answers: "Who is this caller?"
- Authorization answers: "Is this caller allowed to invoke this action on this
  resource?"

The examples in the earlier parts of this repository focus on proving identity
using keys, signatures, and JWTs. This part of the story is about the boundary
where identity becomes action.

A production system usually follows this flow:

1. A user authenticates and receives a signed identity token.
2. The application or tool gateway reads the token and identifies the subject.
3. The system checks policy: user, role, group, tenant, resource, tool name,
   and action.
4. If allowed, the action is executed.
5. If denied, the call fails with a clear authorization failure.

This is not a special "MCP feature"; it is a general engineering pattern. Any
system that exposes tools to authenticated users should check whether that
identity is permitted to invoke that specific tool on that specific resource.

The mental model is:

```text
User identity + policy decision + resource + action
      |                |             |        |
      v                v             v        v
"who are you?"   "are you allowed?"  "what are you touching?"
```

In other words: the token proves identity, but policy enforcement decides
whether the user can actually do anything useful with it.

## Files

```
part2-web-app/
├── idp_server.py              The toy Identity Provider
├── relying_party_server.py    The toy Relying Party
├── trace.py                   Shared helper for the on-page process trace
├── templates/                 Jinja2 HTML templates for both servers
└── static/
    ├── css/style.css
    └── js/trace.js
```

See the top-level [`README.md`](../README.md) for what's intentionally
simplified in this demo compared to a real deployment.
