"""Gateway handler tests without opening a socket.

These exercise authentication, routing, streaming and response translation using
the real handler and a deliberately in-memory upstream transport. They do NOT
establish HTTP socket integration, TLS deployment, native service compatibility
or FHE correctness. test_gateway.py retains the separate socket integration suite.
"""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import socket
import unittest
from types import SimpleNamespace
from unittest import mock

from gateway import (CHUNK_SIZE, KEY_LIMIT, PROBE_LIMIT, Configuration, DeadlineReader, Device,
                     Handler, RESULT_LIMIT, STATUS_LIMIT)


TOKEN_A = "a" * 43
TOKEN_B = "b" * 43
PROTOCOL_HEADERS = {
    "X-Tempo-Ms": "1.5", "X-Pbs": "18", "X-Pfks": "2", "X-Ks": "26",
    "X-Marginals": "6", "X-Initial-Samples": "2",
    "X-Varco-Circuit-Sha256": "d" * 64,
    "X-Varco-Query-Profile": "full51",
}


def header_message(items):
    return http.client.parse_headers(io.BytesIO(
        ("".join(f"{name}: {value}\r\n" for name, value in items) + "\r\n").encode("ascii")))


class MemorySocket:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)


class RecordingBody(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)

    def read1(self, size=-1):
        return self.read(size)


class MemoryResponse:
    def __init__(self, body=b"\x00\xffciphertext", status=200, headers=None):
        self.status = status
        self.body = body
        self.headers = header_message(headers if headers is not None else [
            ("Content-Length", str(len(body))), ("Content-Type", "application/octet-stream"),
            *PROTOCOL_HEADERS.items(), ("X-Private-Upstream", "not-forwarded")])

    def getheaders(self):
        return list(self.headers.items())

    def read(self, amount=None):
        return self.body if amount is None else self.body[:amount]


class MemoryConnection:
    def __init__(self, host, port, timeout, response):
        self.host, self.port, self.timeout = host, port, timeout
        self.response = response
        self.headers = []
        self.upload = bytearray()
        self.send_sizes = []
        self.sock = MemorySocket()
        self.closed = False

    def putrequest(self, method, path, skip_accept_encoding=False):
        self.method, self.path = method, path

    def putheader(self, name, value):
        self.headers.append((name, value))

    def endheaders(self):
        pass

    def send(self, data):
        self.send_sizes.append(len(data))
        self.upload.extend(data)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class HandlerOfflineTests(unittest.TestCase):
    def setUp(self):
        self.devices = (Device(hashlib.sha256(TOKEN_A.encode()).hexdigest(), 9020),
                        Device(hashlib.sha256(TOKEN_B.encode()).hexdigest(), 9021))
        self.config = Configuration(self.devices)
        self.connections = []
        self.response = MemoryResponse()

    def transport(self, host, port, timeout):
        connection = MemoryConnection(host, port, timeout, self.response)
        self.connections.append(connection)
        return connection

    def handler(self, method="GET", path="/stato", body=b"", token=TOKEN_A, extra_headers=()):
        # Deliberately bypass socketserver construction, not any production
        # authorization check: _proxy and _validate run unchanged below.
        handler = object.__new__(Handler)
        handler.command = method
        handler.path = path
        handler.request_version = "HTTP/1.1"
        handler.requestline = f"{method} {path} HTTP/1.1"
        handler.client_address = ("127.0.0.1", 0)
        handler.close_connection = False
        handler.server = SimpleNamespace(configuration=self.config)
        handler.connection = MemorySocket()
        handler.rfile = RecordingBody(body)
        handler.wfile = io.BytesIO()
        values = [("Host", "gateway.example")]
        if token is not None:
            values.append(("Authorization", "Bearer " + token))
        if method == "POST":
            values.append(("Content-Length", str(len(body))))
        handler.headers = header_message([*values, *extra_headers])
        return handler

    def perform(self, handler):
        with mock.patch("gateway.http.client.HTTPConnection", self.transport):
            handler._proxy()
        raw = handler.wfile.getvalue()
        head, body = raw.split(b"\r\n\r\n", 1)
        status = int(head.split(b" ", 2)[1])
        headers = header_message([line.decode().split(": ", 1)
                                  for line in head.split(b"\r\n")[1:]])
        return status, headers, body

    def test_authenticated_routing_selects_only_the_configured_loopback_port(self):
        for token, port in [(TOKEN_A, 9020), (TOKEN_B, 9021)]:
            self.assertEqual(self.perform(self.handler(token=token))[0], 200)
            connection = self.connections[-1]
            self.assertEqual((connection.host, connection.port), ("127.0.0.1", port))
            self.assertEqual(connection.path, "/stato")
            self.assertTrue(connection.closed)
            self.assertNotIn("authorization", {name.lower() for name, _ in connection.headers})

    def test_authentication_is_required_for_status_key_and_probe(self):
        for method, path, body in [("GET", "/stato", b""), ("POST", "/chiave", b"key"),
                                   ("POST", "/varco", b"probe")]:
            for token in (None, "wrong" * 10):
                code, headers, _ = self.perform(self.handler(method, path, body, token))
                self.assertEqual(code, 401)
                self.assertEqual(headers["WWW-Authenticate"], "Bearer")
        self.assertFalse(self.connections)

    def test_no_remote_target_or_administrative_endpoint_can_be_requested(self):
        for method, path in [("GET", "http://remote.example/stato"),
                             ("GET", "/stato?upstream_port=9021"),
                             ("GET", "/%73tato"), ("POST", "/reset"),
                             ("POST", "/iscrivi"), ("POST", "/admin"),
                             ("OPTIONS", "/stato")]:
            self.assertEqual(self.perform(self.handler(method, path, b"x"))[0], 404)
        self.assertFalse(self.connections)

    def test_binary_ciphertext_and_exact_header_values_survive_forwarding(self):
        payload = b"\x00\xff\x80\r\nprobe\x00"
        code, headers, body = self.perform(self.handler("POST", "/varco", payload))
        self.assertEqual(code, 200)
        self.assertEqual(bytes(self.connections[0].upload), payload)
        self.assertEqual(body, self.response.body)
        for name, value in PROTOCOL_HEADERS.items():
            self.assertEqual(headers[name], value)
        self.assertIsNone(headers.get("X-Private-Upstream"))
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_evaluation_key_is_read_and_forwarded_in_bounded_chunks(self):
        payload = bytes(range(256)) * (CHUNK_SIZE // 256 * 3 + 1)
        handler = self.handler("POST", "/chiave", payload)
        self.assertEqual(self.perform(handler)[0], 200)
        self.assertEqual(bytes(self.connections[0].upload), payload)
        self.assertGreater(len(self.connections[0].send_sizes), 1)
        self.assertTrue(all(0 < size <= CHUNK_SIZE for size in self.connections[0].send_sizes))
        self.assertTrue(all(0 < size <= CHUNK_SIZE for size in handler.rfile.read_sizes))

    def test_size_limits_are_checked_before_any_body_read(self):
        for path, limit in [("/chiave", KEY_LIMIT), ("/varco", PROBE_LIMIT)]:
            handler = self.handler("POST", path)
            handler.headers.replace_header("Content-Length", str(limit + 1))
            self.assertEqual(self.perform(handler)[0], 413)
            self.assertEqual(handler.rfile.read_sizes, [])
        self.assertFalse(self.connections)

    def test_duplicate_authorization_and_ambiguous_body_framing_are_rejected(self):
        for extra, expected in [
            ([("Authorization", "Bearer " + TOKEN_B)], 401),
            ([("Content-Length", "1")], 400),
            ([("Transfer-Encoding", "chunked")], 400),
            ([("Origin", "https://untrusted.example")], 403),
            ([("Sec-Fetch-Mode", "cors")], 403),
            ([("Host", "duplicate.example")], 400),
        ]:
            self.assertEqual(self.perform(self.handler("POST", "/varco", b"x", extra_headers=extra))[0], expected)
        self.assertFalse(self.connections)

    def test_missing_or_invalid_content_length_and_empty_post_are_rejected(self):
        for length, expected in [(None, 411), ("-1", 400), ("+1", 400), ("1, 1", 400), ("0", 400)]:
            handler = self.handler("POST", "/varco", b"x")
            if length is None:
                del handler.headers["Content-Length"]
            else:
                handler.headers.replace_header("Content-Length", length)
            self.assertEqual(self.perform(handler)[0], expected)
        self.assertFalse(self.connections)

    def test_truncated_upload_is_never_a_success(self):
        handler = self.handler("POST", "/varco", b"x")
        handler.headers.replace_header("Content-Length", "2")
        self.assertEqual(self.perform(handler)[0], 400)
        self.assertTrue(self.connections[0].closed)

    def test_upstream_key_conflict_is_preserved(self):
        self.response = MemoryResponse(b'{"errore":"different key"}', status=409)
        code, _, body = self.perform(self.handler("POST", "/chiave", b"key"))
        self.assertEqual((code, body), (409, self.response.body))

    def test_truncated_or_oversized_native_responses_are_rejected(self):
        cases = [
            ("/varco", b"x", [("Content-Length", "2")]),
            ("/varco", b"x", [("Content-Length", str(RESULT_LIMIT + 1))]),
            ("/stato", b"", [("Content-Length", str(STATUS_LIMIT + 1))]),
            ("/varco", b"x", [("Content-Length", "1"), ("Content-Length", "1")]),
            ("/varco", b"x", [("Content-Length", "1"), ("Transfer-Encoding", "chunked")]),
        ]
        for path, payload, headers in cases:
            self.response = MemoryResponse(b"x", headers=headers)
            method = "GET" if path == "/stato" else "POST"
            self.assertEqual(self.perform(self.handler(method, path, payload))[0], 502)

    def test_duplicate_binding_headers_are_rejected(self):
        self.response = MemoryResponse(b"x", headers=[("Content-Length", "1"),
                                                       ("X-Varco-Circuit-Sha256", "first"),
                                                       ("x-varco-circuit-sha256", "second")])
        self.assertEqual(self.perform(self.handler("POST", "/varco", b"x"))[0], 502)

    def test_device_lock_serializes_one_evaluator_without_blocking_the_other(self):
        lock = self.devices[0].lock
        lock.acquire()
        try:
            self.assertEqual(self.perform(self.handler())[0], 429)
            self.assertEqual(self.perform(self.handler(token=TOKEN_B))[0], 200)
            self.assertEqual([item.port for item in self.connections], [9021])
        finally:
            lock.release()

    def test_transport_failure_closes_connection_and_releases_device_lock(self):
        with mock.patch("gateway.http.client.HTTPConnection", side_effect=OSError("fixture")):
            handler = self.handler()
            handler._proxy()
        self.assertTrue(handler.wfile.getvalue().startswith(b"HTTP/1.1 502 "))
        self.assertTrue(self.devices[0].lock.acquire(blocking=False))
        self.devices[0].lock.release()


class DeadlineOfflineTests(unittest.TestCase):
    def test_each_raw_read_uses_the_remaining_phase_timeout(self):
        connection = MemorySocket()
        source = RecordingBody(b"abcdef")
        reader = DeadlineReader(source, connection, inactivity_timeout=20, deadline=100)
        target = bytearray(3)
        with mock.patch("gateway.time.monotonic", side_effect=[95.0, 95.1]):
            self.assertEqual(reader.readinto(target), 3)
        self.assertEqual(target, b"abc")
        self.assertEqual(connection.timeouts, [5.0])
        self.assertEqual(source.read_sizes, [3])

    def test_expired_deadline_does_not_read_more_trickled_bytes(self):
        source = RecordingBody(b"header-data")
        reader = DeadlineReader(source, MemorySocket(), inactivity_timeout=20, deadline=100)
        with mock.patch("gateway.time.monotonic", return_value=100.1):
            with self.assertRaises(socket.timeout):
                reader.readinto(bytearray(1))
        self.assertEqual(source.read_sizes, [])

    def test_data_arriving_after_deadline_is_not_accepted(self):
        source = RecordingBody(b"x")
        reader = DeadlineReader(source, MemorySocket(), inactivity_timeout=20, deadline=100)
        with mock.patch("gateway.time.monotonic", side_effect=[99.0, 100.1]):
            with self.assertRaises(socket.timeout):
                reader.readinto(bytearray(1))

    def test_deadline_can_move_from_headers_to_body_without_losing_buffered_data(self):
        source = RecordingBody(b"header\r\nbody")
        reader = DeadlineReader(source, MemorySocket(), inactivity_timeout=20, deadline=100)
        buffered = io.BufferedReader(reader, buffer_size=8)
        with mock.patch("gateway.time.monotonic", return_value=95.0):
            self.assertEqual(buffered.readline(), b"header\r\n")
        reader.deadline = 220
        with mock.patch("gateway.time.monotonic", return_value=110.0):
            self.assertEqual(buffered.read1(4), b"body")
        buffered.close()


if __name__ == "__main__":
    unittest.main()
