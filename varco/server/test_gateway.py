"""Transport and isolation tests. Evaluators are stubs, never FHE engines."""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import http.server
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from gateway import (CHUNK_SIZE, KEY_LIMIT, PROBE_LIMIT, RESPONSE_HEADERS,
                     Configuration, Device, GatewayServer)


TOKEN_A = "a" * 43
TOKEN_B = "b" * 43
PROTOCOL_HEADERS = {
    "X-Tempo-Ms": "1.5", "X-Pbs": "18", "X-Pfks": "2", "X-Ks": "26",
    "X-Marginals": "6", "X-Initial-Samples": "2",
    "X-Varco-Circuit-Sha256": "d" * 64,
    "X-Varco-Query-Profile": "full51",
}


class Stub(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self._respond()

    def do_POST(self):
        self._respond()

    def _respond(self):
        size = int(self.headers.get("Content-Length", 0))
        chunks = []
        remaining = size
        digest = hashlib.sha256()
        while remaining:
            part = self.rfile.read(min(32 * 1024, remaining))
            if not part:
                break
            chunks.append(len(part))
            digest.update(part)
            remaining -= len(part)
        self.server.received.append({"path": self.path, "length": size,
                                     "sha256": digest.hexdigest(), "chunks": chunks,
                                     "headers": dict(self.headers.items())})
        body = (json.dumps({"upstream": self.server.label}).encode() if self.path == "/stato"
                else self.server.response_body)
        self.send_response(self.server.response_status)
        self.send_header("Content-Length", str(len(body) + self.server.extra_declared))
        self.send_header("Content-Type", "application/json" if self.path == "/stato"
                         else "application/octet-stream")
        self.send_header("X-Internal-Private", "must-not-be-forwarded")
        for name, value in PROTOCOL_HEADERS.items():
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


@contextlib.contextmanager
def running(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def stub(label):
    server = http.server.HTTPServer(("127.0.0.1", 0), Stub)
    server.label = label
    server.received = []
    server.response_body = b"\x00\xffciphertext\x00"
    server.response_status = 200
    server.extra_declared = 0
    return server


def device(token, port):
    return Device(hashlib.sha256(token.encode()).hexdigest(), port)


class GatewayIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.a = self.stack.enter_context(running(stub("A")))
        self.b = self.stack.enter_context(running(stub("B")))
        self.config = Configuration((device(TOKEN_A, self.a.server_port),
                                     device(TOKEN_B, self.b.server_port)))
        self.gateway = self.stack.enter_context(running(GatewayServer(self.config, port=0)))

    def request(self, method, path, body=None, token=TOKEN_A, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.gateway.server_port, timeout=3)
        values = {"Authorization": "Bearer " + token} if token else {}
        values.update(headers or {})
        try:
            connection.request(method, path, body=body, headers=values)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def raw(self, head):
        with socket.create_connection(("127.0.0.1", self.gateway.server_port), timeout=3) as connection:
            connection.sendall(head)
            response = http.client.HTTPResponse(connection)
            response.begin()
            return response.status, response.read()

    def test_token_routes_each_device_to_its_distinct_evaluator(self):
        for token, label in [(TOKEN_A, "A"), (TOKEN_B, "B")]:
            code, _, body = self.request("GET", "/stato", token=token)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["upstream"], label)
        self.assertEqual(len(self.a.received), 1)
        self.assertEqual(len(self.b.received), 1)
        for upstream in (self.a, self.b):
            headers = {name.lower(): value for name, value in upstream.received[0]["headers"].items()}
            self.assertNotIn("authorization", headers)
            self.assertEqual(headers["host"], f"127.0.0.1:{upstream.server_port}")

    def test_unauthenticated_status_and_mutations_never_reach_evaluator(self):
        for path, method, body in [("/stato", "GET", None), ("/chiave", "POST", b"x"),
                                   ("/varco", "POST", b"x")]:
            for token in (None, "wrong" * 10):
                self.assertEqual(self.request(method, path, body, token)[0], 401)
        self.assertFalse(self.a.received)
        self.assertFalse(self.b.received)

    def test_only_exact_mobile_routes_are_available(self):
        for method, path in [("GET", "/reset"), ("POST", "/iscrivi"),
                             ("POST", "/admin"), ("GET", "/stato?upstream=9021"),
                             ("GET", "http://127.0.0.1:9021/stato"),
                             ("DELETE", "/stato"), ("GET", "/%73tato")]:
            self.assertEqual(self.request(method, path)[0], 404)
        self.assertFalse(self.a.received)

    def test_binary_payload_and_all_fhe_headers_are_preserved(self):
        payload = b"\x00\xff\x80\r\nprobe\x00"
        code, headers, result = self.request("POST", "/varco", payload)
        self.assertEqual(code, 200)
        self.assertEqual(result, self.a.response_body)
        normalized = {name.lower(): value for name, value in headers.items()}
        for name, value in PROTOCOL_HEADERS.items():
            self.assertEqual(normalized[name.lower()], value)
        self.assertNotIn("x-internal-private", normalized)
        self.assertEqual(normalized["cache-control"], "no-store")
        self.assertEqual(self.a.received[0]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_key_upload_is_forwarded_in_bounded_chunks(self):
        payload = bytes(range(256)) * (CHUNK_SIZE // 256 * 3 + 1)
        self.assertEqual(self.request("POST", "/chiave", payload)[0], 200)
        received = self.a.received[0]
        self.assertEqual(received["length"], len(payload))
        self.assertEqual(received["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertGreater(len(received["chunks"]), 1)

    def test_size_limits_reject_before_reading_a_body(self):
        for path, maximum in [("/chiave", KEY_LIMIT), ("/varco", PROBE_LIMIT)]:
            raw = (f"POST {path} HTTP/1.1\r\nHost: localhost\r\n"
                   f"Authorization: Bearer {TOKEN_A}\r\nContent-Length: {maximum+1}\r\n\r\n").encode()
            self.assertEqual(self.raw(raw)[0], 413)
        self.assertFalse(self.a.received)

    def test_ambiguous_framing_and_duplicate_authentication_are_rejected(self):
        for headers, status in [
            ("Content-Length: 1\r\nContent-Length: 1\r\n", 400),
            ("Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", 400),
            ("Content-Length: +1\r\n", 400),
            (f"Authorization: Bearer {TOKEN_B}\r\nContent-Length: 1\r\n", 401),
            ("Origin: https://untrusted.example\r\nContent-Length: 1\r\n", 403),
        ]:
            raw = (f"POST /varco HTTP/1.1\r\nHost: localhost\r\n"
                   f"Authorization: Bearer {TOKEN_A}\r\n{headers}\r\n").encode()
            self.assertEqual(self.raw(raw)[0], status)
        self.assertFalse(self.a.received)

    def test_upstream_conflict_does_not_replace_the_installed_key(self):
        self.a.response_status = 409
        self.a.response_body = b'{"errore":"different key already installed"}'
        code, _, body = self.request("POST", "/chiave", b"different-key")
        self.assertEqual(code, 409)
        self.assertEqual(body, self.a.response_body)

    def test_truncated_upstream_reply_does_not_become_a_success(self):
        self.a.extra_declared = 10
        self.assertEqual(self.request("POST", "/varco", b"probe")[0], 502)

    def test_device_serialization_does_not_block_a_different_device(self):
        lock = self.config.devices[0].lock
        lock.acquire()
        try:
            self.assertEqual(self.request("GET", "/stato")[0], 429)
            self.assertEqual(self.request("GET", "/stato", token=TOKEN_B)[0], 200)
        finally:
            lock.release()


class ConfigurationTests(unittest.TestCase):
    def configuration(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gateway.json"
            path.write_text(data if isinstance(data, str) else json.dumps(data))
            path.chmod(0o600)
            return Configuration.load(path)

    def test_duplicate_token_or_evaluator_is_rejected(self):
        original = {"token_sha256": "a" * 64, "upstream_port": 9020}
        for other in [original, {"token_sha256": "b" * 64, "upstream_port": 9020},
                      {"token_sha256": "a" * 64, "upstream_port": 9021}]:
            with self.assertRaises(ValueError):
                self.configuration({"devices": [original, other]})

    def test_configuration_cannot_select_remote_upstream_hosts(self):
        with self.assertRaises(ValueError):
            self.configuration({"devices": [{"token_sha256": "a" * 64,
                                               "upstream_port": 9020,
                                               "upstream_host": "remote.example"}]})

    def test_duplicate_json_and_nonfinite_timeouts_are_rejected(self):
        with self.assertRaises(ValueError):
            self.configuration('{"devices": [], "devices": []}')
        with self.assertRaises(ValueError):
            self.configuration('{"devices": [], "client_timeout_seconds": NaN}')

    def test_placeholder_credentials_do_not_start(self):
        with self.assertRaises(ValueError):
            self.configuration({"devices": [{"token_sha256": "REPLACE_ME", "upstream_port": 9020}]})


if __name__ == "__main__":
    unittest.main()
