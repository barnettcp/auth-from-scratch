from __future__ import annotations

import os
import sys
import unittest
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import idp_server
from jwt_helpers import verify_jwt
from policy_engine import evaluate, load_policy


POLICY_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "policy", "policy.json")


class PolicyEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(POLICY_PATH)

    def evaluate(self, username, tool, resource, roles):
        return evaluate(self.policy, {
            "subject": username,
            "roles": roles,
            "client": "lighthouse-notes-demo",
            "audience": "urn:lighthouse:tool-gateway",
            "tool": tool,
            "resource": resource,
            "action": "invoke",
        })

    def test_alice_can_read_team_alpha(self):
        decision = self.evaluate("alice", "read_note", "team-alpha", ["reader"])
        self.assertEqual(decision["effect"], "allow")

    def test_alice_cannot_write_team_alpha(self):
        decision = self.evaluate("alice", "write_note", "team-alpha", ["reader"])
        self.assertEqual(decision["effect"], "deny")

    def test_bob_can_write_team_alpha_and_beta(self):
        for resource in ("team-alpha", "team-beta"):
            decision = self.evaluate("bob", "write_note", resource, ["editor"])
            self.assertEqual(decision["effect"], "allow")

    def test_unknown_subject_and_resource_default_deny(self):
        unknown = self.evaluate("nobody", "read_note", "team-alpha", [])
        unknown_resource = self.evaluate("bob", "read_note", "other-team", ["editor"])
        self.assertEqual(unknown["effect"], "deny")
        self.assertEqual(unknown_resource["effect"], "deny")


class TokenExchangeTests(unittest.TestCase):
    def setUp(self):
        idp_server.app.config.update(TESTING=True)
        self.client = idp_server.app.test_client()
        idp_server.PENDING_CODES.clear()
        with idp_server.AUDIT_LOCK:
            idp_server.USED_EXCHANGE_REQUESTS.clear()
            idp_server.DENIAL_AUDIT_LOG.clear()

    def redeem_code(self, username="alice"):
        code = f"test-code-{username}-{time.time_ns()}"
        idp_server.PENDING_CODES[code] = {
            "username": username,
            "client_id": "lighthouse-notes-demo",
            "redirect_uri": "http://localhost:5002/callback",
            "expires": time.time() + 60,
            "used": False,
        }
        response = self.client.post("/token", json={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:5002/callback",
            "client_id": "lighthouse-notes-demo",
        })
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def exchange(self, id_jag, tool, resource):
        return self.client.post("/token", json={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": id_jag,
            "subject_token_type": "urn:example:oauth:token-type:id-jag",
            "requested_token_type": "urn:example:oauth:token-type:tool-access-token",
            "audience": "urn:lighthouse:tool-gateway",
            "resource": resource,
            "scope": f"tool:{tool}",
            "client_id": "lighthouse-notes-demo",
        })

    def test_code_redemption_issues_id_token_and_id_jag(self):
        response = self.redeem_code("alice")
        self.assertIn("id_token", response)
        self.assertIn("id_jag", response)

        claims = verify_jwt(
            response["id_jag"],
            idp_server._jag_public_key,
            issuer=idp_server.ISSUER_URL,
            audiences={"lighthouse-notes-demo"},
            subject="alice",
        )
        self.assertEqual(claims["roles"], ["reader"])

    def test_reusing_authorization_code_fails(self):
        code = "single-use-code"
        idp_server.PENDING_CODES[code] = {
            "username": "alice",
            "client_id": "lighthouse-notes-demo",
            "redirect_uri": "http://localhost:5002/callback",
            "expires": time.time() + 60,
            "used": False,
        }
        request = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:5002/callback",
            "client_id": "lighthouse-notes-demo",
        }
        self.assertEqual(self.client.post("/token", json=request).status_code, 200)
        self.assertEqual(self.client.post("/token", json=request).status_code, 400)

    def test_alice_write_exchange_is_denied(self):
        redeemed = self.redeem_code("alice")
        response = self.exchange(redeemed["id_jag"], "write_note", "team-alpha")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["error"], "access_denied")

    def test_bob_write_exchange_issues_scoped_tool_token(self):
        redeemed = self.redeem_code("bob")
        response = self.exchange(redeemed["id_jag"], "write_note", "team-alpha")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        claims = verify_jwt(
            payload["access_token"],
            idp_server._tool_public_key,
            issuer=idp_server.ISSUER_URL,
            audiences={"urn:lighthouse:tool-gateway"},
            subject="bob",
        )
        self.assertEqual(claims["authorization_details"][0]["tool"], "write_note")
        self.assertEqual(claims["authorization_details"][0]["resource"], "team-alpha")

    def test_tampered_jag_exchange_is_rejected(self):
        redeemed = self.redeem_code("alice")
        header_segment, payload_segment, signature_segment = redeemed["id_jag"].split(".")
        replacement = "A" if signature_segment[0] != "A" else "B"
        tampered_signature = replacement + signature_segment[1:]
        tampered = f"{header_segment}.{payload_segment}.{tampered_signature}"
        response = self.exchange(tampered, "read_note", "team-alpha")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "invalid_grant")

    def test_unsupported_grant_is_rejected(self):
        response = self.client.post("/token", json={
            "grant_type": "unsupported",
            "code": "anything",
        })
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "unsupported_grant_type")

    def test_unsupported_subject_token_type_is_rejected(self):
        response = self.exchange("not-a-jag", "read_note", "team-alpha")
        # Replace only the token-type field to isolate the subject-token check.
        response = self.client.post("/token", json={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": "not-a-jag",
            "subject_token_type": "urn:example:unsupported",
            "requested_token_type": "urn:example:oauth:token-type:tool-access-token",
            "audience": "urn:lighthouse:tool-gateway",
            "resource": "team-alpha",
            "scope": "tool:read_note",
            "client_id": "lighthouse-notes-demo",
        })
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "unsupported_subject_token_type")

    def test_unknown_resource_and_tool_are_rejected(self):
        redeemed = self.redeem_code("bob")
        unknown_resource = self.exchange(redeemed["id_jag"], "read_note", "unknown-resource")
        unknown_tool = self.exchange(redeemed["id_jag"], "unknown_tool", "team-alpha")
        self.assertEqual(unknown_resource.status_code, 400)
        self.assertEqual(unknown_resource.get_json()["error"], "invalid_target")
        self.assertEqual(unknown_tool.status_code, 400)
        self.assertEqual(unknown_tool.get_json()["error"], "invalid_target")

    def test_charlie_exchange_is_denied(self):
        redeemed = self.redeem_code("charlie")
        response = self.exchange(redeemed["id_jag"], "read_note", "team-alpha")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["error"], "access_denied")

    def test_exact_exchange_request_cannot_be_replayed(self):
        redeemed = self.redeem_code("bob")
        first = self.exchange(redeemed["id_jag"], "read_note", "team-alpha")
        second = self.exchange(redeemed["id_jag"], "read_note", "team-alpha")
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 400)
        self.assertIn("already processed", second.get_json()["detail"])

    def test_different_exchange_request_using_same_jag_is_allowed(self):
        redeemed = self.redeem_code("bob")
        alpha = self.exchange(redeemed["id_jag"], "read_note", "team-alpha")
        beta = self.exchange(redeemed["id_jag"], "write_note", "team-beta")
        self.assertEqual(alpha.status_code, 200)
        self.assertEqual(beta.status_code, 200)

    def test_denial_audit_records_policy_decision(self):
        redeemed = self.redeem_code("alice")
        denied = self.exchange(redeemed["id_jag"], "write_note", "team-alpha")
        audit = self.client.get("/audit/denials")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(audit.status_code, 200)
        records = audit.get_json()["denials"]
        matching = [record for record in records if record["error"] == "access_denied"]
        self.assertTrue(matching)
        self.assertEqual(matching[0]["subject"], "alice")
        self.assertEqual(matching[0]["tool"], "write_note")
        self.assertEqual(matching[0]["resource"], "team-alpha")

    def test_jwks_publishes_three_key_ids(self):
        response = self.client.get("/jwks")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        key_ids = {key["kid"] for key in payload["keys"]}
        self.assertEqual(
            key_ids,
            {"id-token-key", "id-jag-key", "tool-token-key"},
        )


if __name__ == "__main__":
    unittest.main()
