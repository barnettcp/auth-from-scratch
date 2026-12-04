from __future__ import annotations

import html
import os
import re
import socket
import sys
import threading
import time
import unittest

import requests
from werkzeug.serving import make_server

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import idp_server
import relying_party_server


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_server(url: str) -> None:
    for _ in range(50):
        try:
            if requests.get(url, timeout=0.2).status_code < 500:
                return
        except requests.RequestException:
            pass
        time.sleep(0.02)
    raise RuntimeError(f"Server did not start at {url}")


class EndToEndTokenExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idp_port = free_port()
        cls.rp_port = free_port()
        cls.idp_url = f"http://127.0.0.1:{cls.idp_port}"
        cls.rp_url = f"http://127.0.0.1:{cls.rp_port}"

        idp_server.ISSUER_URL = cls.idp_url
        relying_party_server.IDP_BASE_URL = cls.idp_url
        relying_party_server.TRUSTED_ISSUER = cls.idp_url
        relying_party_server.OUR_REDIRECT_URI = f"{cls.rp_url}/callback"

        cls.idp_server = make_server("127.0.0.1", cls.idp_port, idp_server.app)
        cls.rp_server = make_server("127.0.0.1", cls.rp_port, relying_party_server.app)
        cls.idp_thread = threading.Thread(target=cls.idp_server.serve_forever, daemon=True)
        cls.rp_thread = threading.Thread(target=cls.rp_server.serve_forever, daemon=True)
        cls.idp_thread.start()
        cls.rp_thread.start()
        wait_for_server(cls.idp_url)
        wait_for_server(cls.rp_url)

    @classmethod
    def tearDownClass(cls):
        cls.rp_server.shutdown()
        cls.idp_server.shutdown()
        cls.rp_thread.join(timeout=2)
        cls.idp_thread.join(timeout=2)

    def login(self, username: str, password: str) -> requests.Response:
        session = requests.Session()
        login_response = session.get(f"{self.rp_url}/login", allow_redirects=False)
        self.assertEqual(login_response.status_code, 302)

        authorize_response = session.get(login_response.headers["Location"], allow_redirects=False)
        self.assertEqual(authorize_response.status_code, 200)

        fields = {}
        for name in ("client_id", "redirect_uri", "state", "trace_b64"):
            match = re.search(rf'name="{name}" value="([^"]*)"', authorize_response.text)
            self.assertIsNotNone(match, f"Missing {name} hidden field")
            fields[name] = html.unescape(match.group(1))

        callback_response = session.post(
            f"{self.idp_url}/authorize/login",
            data={
                **fields,
                "username": username,
                "password": password,
            },
            allow_redirects=True,
        )
        callback_response._demo_session = session
        return callback_response

    def test_alice_read_is_allowed_by_exchanged_token(self):
        response = self.login(
            "alice",
            "correct-horse-battery-staple",
        )
        self.assertEqual(response.url, f"{self.rp_url}/welcome?resource=team-alpha")
        session = response._demo_session

        tool_response = session.get(
            f"{self.rp_url}/tool/read_note",
            params={"resource": "team-alpha"},
        )
        self.assertEqual(tool_response.status_code, 200)
        self.assertIn("Tool allowed", tool_response.text)
        self.assertIn("Exchanged tool token claims", tool_response.text)

    def test_alice_write_is_denied_without_tool_token_execution(self):
        response = self.login(
            "alice",
            "correct-horse-battery-staple",
        )
        self.assertEqual(response.url, f"{self.rp_url}/welcome?resource=team-alpha")
        session = response._demo_session

        tool_response = session.get(
            f"{self.rp_url}/tool/write_note",
            params={"resource": "team-alpha"},
        )
        self.assertEqual(tool_response.status_code, 200)
        self.assertIn("Tool denied", tool_response.text)
        self.assertIn("did not issue a token", tool_response.text)

    def test_bob_write_team_alpha_is_allowed(self):
        response = self.login("bob", "hunter2-but-better")
        self.assertIn("/welcome", response.url)
        session = response._demo_session

        tool_response = session.get(
            f"{self.rp_url}/tool/write_note",
            params={"resource": "team-alpha"},
        )
        self.assertIn("Tool allowed", tool_response.text)
        self.assertIn("write_note", tool_response.text)

    def test_charlie_is_denied_without_issuance(self):
        response = self.login("charlie", "charlie-demo-password")
        self.assertIn("/welcome", response.url)
        session = response._demo_session

        tool_response = session.get(
            f"{self.rp_url}/tool/read_note",
            params={"resource": "team-alpha"},
        )
        self.assertIn("Tool denied", tool_response.text)
        self.assertIn("did not issue a token", tool_response.text)

    def test_wrong_password_reaches_login_error(self):
        response = self.login("alice", "wrong-password")
        self.assertIn("Incorrect username or password.", response.text)


if __name__ == "__main__":
    unittest.main()
