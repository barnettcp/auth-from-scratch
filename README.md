# auth-from-scratch

A small, illustrated walkthrough of how modern authentication and single
sign-on (SSO) actually work under the hood — public/private key pairs,
signatures, JWTs, and the full OIDC-style login "dance" — built from the
primitives up, in Python, with a runnable toy web app at the end.

This repository doesn't teach you how to configure Okta or Auth0. It teaches
you what those services are doing for you, so that configuring them (or
reasoning about whether they're secure) stops feeling like trusting a black
box.

The repo is structured as a teaching progression: first prove identity, then
show how that identity becomes authorizable actions, including tool access and
policy enforcement.

This was built as a personal project so I could learn a bit about what
is happening behind the scenes with SSO, and to see it in code. After initial 
testing, this appears to be working well enough for me to refer to and digest
over time. Do not expect updates, but feel free to reach out if there are
recommended improvements.


## Who this is for

Anyone comfortable reading Python who has used an SSO provider (Okta, Auth0,
Google/Microsoft sign-in, etc.) as a consumer or an administrator, but has
never seen the mechanics underneath — particularly the moment where a
public/private key pair turns into "you can trust this login."

## How the repository is organized

```
auth-from-scratch/
├── part1-foundations/       8 Jupyter notebooks, in order, building up
│                            from symmetric encryption to a full simulated
│                            SSO login flow and then the identity-vs-tool-access
│                            boundary
├── part2-web-app/           Two small Flask servers -- a toy Identity
│                            Provider ("Aegis ID") and a toy Relying Party
│                            ("Lighthouse Notes") -- doing a real, simplified
│                            OIDC-style login over actual HTTP, with a live
│                            on-page trace of every step, and the authorization
│                            exchange that decides whether a logged-in user may
│                            invoke a tool on a resource
```

### Part 1 — Foundations (start here)

Work through these in order; each one builds on the last.

| Notebook | What it covers |
|---|---|
| `01_symmetric_encryption.ipynb` | One shared key, both directions — and the problem it can't solve |
| `02_asymmetric_keypairs.ipynb` | Public/private key pairs; encrypt with public, decrypt with private |
| `03_hashing.ipynb` | One-way fingerprints; why passwords are stored hashed, salted, and slow |
| `04_digital_signatures.ipynb` | The flip: sign with the private key, verify with the public key — the actual foundation of trust |
| `05_building_a_jwt_by_hand.ipynb` | Constructing a JWT byte-by-byte, no libraries |
| `06_verifying_and_forging_jwts.ipynb` | Verifying a token correctly, then trying (and failing) to forge one |
| `07_simulated_oidc_dance.ipynb` | The full login choreography, in plain Python objects — Identity Provider, Relying Party, and the browser in between |
| `08_tool_access_and_policy.ipynb` | The conceptual boundary between authenticated identity and allowed tool access — who you are vs what you can do |

Run them with Jupyter:

```bash
pip install -r requirements.txt
jupyter notebook part1-foundations/
```

### Part 2 — A real (toy) web app

The same flow as Notebook 7, rebuilt as two actual HTTP servers so you can
watch it happen in a browser, with a live process trace narrating each step
as it occurs.

This is the main practical continuation of the repo's story: first the user is
verified as a real subject, and then the app checks whether that subject may
invoke a given tool or action. The second half of the demo is intentionally
about policy enforcement after a successful login.

See [`part2-web-app/README.md`](part2-web-app/README.md) for instructions.

### Tool access and authorization

The main repo flow now keeps the identity-vs-authorization distinction inside
Part 2 itself. The app shows the complete story: a user authenticates, the app
verifies the token, and then checks whether that identity may invoke a specific
tool on a specific resource.

This is the same basic production pattern as API and tool gateways: identity is
proof of who the caller is; policy is the decision about what that caller may
do.

## How this maps onto Okta / Auth0 / real SSO

| In this repository | In a real deployment |
|---|---|
| Aegis ID (toy Identity Provider) | Okta, Auth0, Google, Microsoft Entra ID, etc. |
| Lighthouse Notes (toy Relying Party) | Your application — e.g. a service you host on your Raspberry Pi |
| The signed identity token exchanged after login | An OIDC ID token (a JWT) |
| The assertion exchanged for tool authorization | A short-lived, signed toy ID-JAG |
| The result of the token exchange | A signed tool access token with exact authorization details |
| "Only Aegis ID's private key can produce a valid signature" | The exact reason you can trust a login without your app ever seeing your password |

## What's intentionally simplified

This is a teaching tool, not a reference implementation. Each script also
carries these notes inline, but for visibility:

- Runs over plain HTTP on `localhost`, not HTTPS — a real deployment
  requires TLS end to end.
- No PKCE, nonce replay protection, consent screen, refresh tokens, or rate
  limiting.
- No DPoP/mTLS proof-of-possession, token introspection, persistent consent,
  revocation, or distributed replay cache.
- Signing keys are generated fresh in memory each time a server starts, and
  the user directory contains four hardcoded accounts. A real Identity Provider's
  signing key is a long-lived, carefully protected secret, and its user
  store is persistent and access-controlled.
- No client secret or signed client assertion is used at the token endpoint.
- The token-exchange demonstration uses illustrative URNs and does not claim
  complete RFC 8693 or ID-JAG interoperability.
- The on-page "process trace" is a teaching aid with no equivalent in a real
  protocol — real identity providers don't narrate themselves to the browser.

**DO NOT deploy any part of this repository as an actual authentication system.**

## Requirements

- Python 3.10+
- `pip install -r requirements.txt`

## A note on how this repository was built

This repository — including all initial code, notebooks, and this README — was
generated by Claude (Anthropic), at the request of and in collaboration with
me (a real human) who directed its structure, scope, and teaching approach. It has been
reviewed and executed end to end to confirm the code runs and the login flow
completes successfully, including its failure paths (wrong password, tampered
tokens, mismatched state). It has not been audited by a security
professional and, as noted above, is not production software.

The goal was a correct, well-explained teaching resource both for myself and for whoever
might find it useful. However, disclosing how it was made is part of
being straightforward about that. Corrections and issues are welcome.

## License

MIT — see [`LICENSE`](LICENSE).
