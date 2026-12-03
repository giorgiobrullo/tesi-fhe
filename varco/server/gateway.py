#!/usr/bin/env python3
"""Authenticated, bounded transport to preconfigured loopback varco-server evaluators.

Used in two ways: standalone, each fixed device token addresses its own evaluator
(see README.md); and as the HTTP base of session_server.py, which reuses its server,
request validation and bounded forwarding. It never loads a client secret or
interprets biometric data; TLS is terminated by a local reverse proxy.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import http.server
import io
import json
import math
import re
import secrets
import socket
import socketserver
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path


KEY_LIMIT = 320 * 1024 * 1024
PROBE_LIMIT = 64 * 1024
STATUS_LIMIT = 4 * 1024 * 1024
RESULT_LIMIT = 128 * 1024
CHUNK_SIZE = 64 * 1024
ROUTES = {("GET", "/stato"): 0, ("POST", "/chiave"): KEY_LIMIT,
          ("POST", "/varco"): PROBE_LIMIT}
RESPONSE_HEADERS = frozenset({
    "content-type", "x-tempo-ms", "x-pbs", "x-pfks", "x-ks",
    "x-marginals", "x-initial-samples", "x-varco-circuit-sha256",
    "x-varco-query-profile",
})
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_\-]{32,256}\Z")


def strict_json(text: str):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError("chiave JSON duplicata")
            result[key] = value
        return result

    def constant(_value):
        raise ValueError("numero JSON non finito")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def integer(value, minimum: int, maximum: int, label: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} fuori intervallo")
    return value


def seconds(value, label: str) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 1 <= value <= 600:
        raise ValueError(f"{label} deve essere compreso tra 1 e 600 secondi")
    return float(value)


@dataclass
class Device:
    token_sha256: str
    upstream_port: int
    # The native evaluator is sequential and key-bound. Do not accumulate work
    # for one device while holding connections for a different device.
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


@dataclass
class Configuration:
    devices: tuple[Device, ...]
    listen_port: int = 9040
    max_connections: int = 8
    client_timeout: float = 20
    upload_timeout: float = 120
    upstream_timeout: float = 180

    @classmethod
    def load(cls, path: Path) -> "Configuration":
        if path.stat().st_size > 64 * 1024:
            raise ValueError("configurazione troppo grande")
        if path.stat().st_mode & 0o077:
            raise ValueError("la configurazione deve essere privata: chmod 600 sul file")
        data = strict_json(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) - {
            "listen_port", "max_connections", "client_timeout_seconds",
            "upload_timeout_seconds", "upstream_timeout_seconds", "devices",
        }:
            raise ValueError("campi configurazione non validi")
        raw_devices = data.get("devices")
        if not isinstance(raw_devices, list) or not 1 <= len(raw_devices) <= 64:
            raise ValueError("configurare da 1 a 64 dispositivi")
        devices = []
        hashes, ports = set(), set()
        for value in raw_devices:
            if not isinstance(value, dict) or set(value) != {"token_sha256", "upstream_port"}:
                raise ValueError("campi dispositivo non validi")
            digest = value["token_sha256"]
            port = integer(value["upstream_port"], 1, 65535, "porta evaluator")
            if not isinstance(digest, str) or not HEX64.fullmatch(digest):
                raise ValueError("token_sha256 deve essere un digest SHA-256 esadecimale")
            if digest in hashes or port in ports:
                raise ValueError("ogni dispositivo deve avere token ed evaluator distinti")
            hashes.add(digest)
            ports.add(port)
            devices.append(Device(digest, port))
        listen_port = integer(data.get("listen_port", 9040), 1, 65535, "porta gateway")
        if listen_port in ports:
            raise ValueError("gateway ed evaluator devono usare porte diverse")
        return cls(
            tuple(devices), listen_port,
            integer(data.get("max_connections", 8), 1, 64, "connessioni massime"),
            seconds(data.get("client_timeout_seconds", 20), "timeout client"),
            seconds(data.get("upload_timeout_seconds", 120), "timeout upload"),
            seconds(data.get("upstream_timeout_seconds", 180), "timeout evaluator"),
        )

    def authenticate(self, authorization: str) -> Device | None:
        if not authorization.startswith("Bearer "):
            return None
        token = authorization[7:]
        if not TOKEN.fullmatch(token):
            return None
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        selected = None
        # Compare all configured hashes, rather than leaking a token's position
        # by returning early. No credential is forwarded to the evaluator.
        for device in self.devices:
            if hmac.compare_digest(digest, device.token_sha256):
                selected = device
        return selected


class GatewayServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    block_on_close = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, configuration: Configuration, *, port: int | None = None):
        self.configuration = configuration
        self.slots = threading.BoundedSemaphore(configuration.max_connections)
        # No remotely supplied upstream host and no public cleartext listener.
        super().__init__(("127.0.0.1", configuration.listen_port if port is None else port), Handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(self.configuration.client_timeout)
        return connection, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 2\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # A default traceback can contain request details. Transport failures
        # close the request and do not emit payloads, authorization or paths.
        pass


class GatewayError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class DeadlineReader(io.RawIOBase):
    """A phase deadline applied to each underlying receive, including headers.

    A timeout on BufferedReader.read/readline alone limits an individual recv,
    not a slowly trickled complete header/body. read1 performs at most one raw
    receive; the outer BufferedReader re-enters this check for every receive.
    """
    def __init__(self, source, connection, inactivity_timeout: float, deadline: float):
        super().__init__()
        self.source = source
        self.connection = connection
        self.inactivity_timeout = inactivity_timeout
        self.deadline = deadline

    def readable(self):
        return True

    def readinto(self, target):
        if not target:
            return 0
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("request phase deadline exceeded")
        self.connection.settimeout(min(self.inactivity_timeout, remaining))
        data = self.source.read1(len(target))
        if time.monotonic() > self.deadline:
            raise socket.timeout("request phase deadline exceeded")
        target[:len(data)] = data
        return len(data)

    def close(self):
        try:
            self.source.close()
        finally:
            super().close()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "VarcoGateway"
    sys_version = ""

    def setup(self):
        super().setup()
        timeout = self.server.configuration.client_timeout
        self._read_deadline = DeadlineReader(self.rfile, self.connection, timeout,
                                              time.monotonic() + timeout)
        self.rfile = io.BufferedReader(self._read_deadline, buffer_size=16 * 1024)

    def log_message(self, format, *args):
        pass

    def version_string(self):
        return self.server_version

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler otherwise reflects arbitrary request syntax in
        # an HTML response. Use a fixed, bounded error representation instead.
        self._error(code, "richiesta HTTP non valida")

    def handle_expect_100(self):
        try:
            self._validate()
        except GatewayError as error:
            self._error(error.status, error.message)
            return False
        self.send_response_only(100)
        self.end_headers()
        return True

    def _error(self, status: int, message: str, code: str | None = None):
        # `code` is a stable identifier for clients; `errore` stays as the readable fallback.
        body = {"errore": message} if code is None else {"errore": message, "code": code}
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if status in (429, 503):
            self.send_header("Retry-After", "2")
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _validate(self) -> tuple[Device, int]:
        # All public routes require authentication, including status. Only
        # exact paths are accepted: no query string, percent aliases or /reset.
        authorization = self.headers.get_all("Authorization", [])
        if len(authorization) != 1:
            raise GatewayError(401, "autenticazione richiesta")
        device = self.server.configuration.authenticate(authorization[0])
        if device is None:
            raise GatewayError(401, "autenticazione non valida")
        if (self.command, self.path) not in ROUTES:
            raise GatewayError(404, "percorso non disponibile")
        if len(self.headers.get_all("Host", [])) != 1:
            raise GatewayError(400, "header Host non valido")
        if self.headers.get_all("Transfer-Encoding"):
            raise GatewayError(400, "usare Content-Length, senza Transfer-Encoding")
        if self.headers.get_all("Origin") or any(name.lower().startswith("sec-fetch-") for name in self.headers):
            raise GatewayError(403, "accesso browser diretto non consentito")
        if len(self.headers) > 64 or sum(len(k) + len(v) + 4 for k, v in self.headers.items()) > 16384:
            raise GatewayError(431, "header troppo grandi")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) > 1 or (lengths and not re.fullmatch(r"[0-9]{1,12}", lengths[0])):
            raise GatewayError(400, "Content-Length non valido")
        if not lengths and self.command == "POST":
            raise GatewayError(411, "Content-Length richiesto")
        length = int(lengths[0]) if lengths else 0
        if length > ROUTES[(self.command, self.path)]:
            raise GatewayError(413, "corpo della richiesta troppo grande")
        if self.command == "POST" and length == 0:
            raise GatewayError(400, "corpo della richiesta vuoto")
        return device, length

    def do_GET(self):
        self._proxy()

    def do_POST(self):
        self._proxy()

    def do_PUT(self):
        self._proxy()

    def do_DELETE(self):
        self._proxy()

    def do_PATCH(self):
        self._proxy()

    def do_OPTIONS(self):
        self._proxy()

    def do_HEAD(self):
        self._proxy()

    def _proxy(self):
        self.close_connection = True
        try:
            device, length = self._validate()
        except GatewayError as error:
            self._error(error.status, error.message)
            return
        if not device.lock.acquire(blocking=False):
            self._error(429, "il dispositivo ha già una richiesta in elaborazione")
            return
        connection = None
        try:
            config = self.server.configuration
            connection = http.client.HTTPConnection("127.0.0.1", device.upstream_port,
                                                    timeout=config.upstream_timeout)
            connection.putrequest(self.command, self.path, skip_accept_encoding=True)
            connection.putheader("Content-Length", str(length))
            if self.command == "POST":
                connection.putheader("Content-Type", "application/octet-stream")
            connection.putheader("Connection", "close")
            connection.endheaders()
            # Stream the evaluation key; never allocate the complete upload.
            remaining = length
            deadline = time.monotonic() + config.upload_timeout
            if hasattr(self, "_read_deadline"):
                self._read_deadline.deadline = deadline
            while remaining:
                available = deadline - time.monotonic()
                if available <= 0:
                    raise GatewayError(408, "tempo di caricamento scaduto")
                self.connection.settimeout(min(config.client_timeout, available))
                try:
                    chunk = self.rfile.read1(min(CHUNK_SIZE, remaining))
                except (socket.timeout, TimeoutError) as error:
                    raise GatewayError(408, "tempo di caricamento scaduto") from error
                if not chunk:
                    raise GatewayError(400, "corpo della richiesta incompleto")
                available = deadline - time.monotonic()
                if available <= 0:
                    raise GatewayError(408, "tempo di caricamento scaduto")
                connection.sock.settimeout(min(config.upstream_timeout, available))
                connection.send(chunk)
                remaining -= len(chunk)
            connection.sock.settimeout(config.upstream_timeout)
            response = connection.getresponse()
            if response.status < 200 or response.status > 599:
                raise GatewayError(502, "risposta evaluator non valida")
            if len(response.headers) > 64 or sum(len(k) + len(v) + 4 for k, v in response.getheaders()) > 16384:
                raise GatewayError(502, "header risposta evaluator troppo grandi")
            response_limit = STATUS_LIMIT if self.path == "/stato" else RESULT_LIMIT
            content_lengths = response.headers.get_all("Content-Length", [])
            if len(content_lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", content_lengths[0]):
                raise GatewayError(502, "lunghezza risposta evaluator non valida")
            if response.headers.get_all("Transfer-Encoding"):
                raise GatewayError(502, "framing risposta evaluator non valido")
            size = int(content_lengths[0])
            if size > response_limit:
                raise GatewayError(502, "risposta evaluator troppo grande")
            headers = []
            seen = set()
            for name, value in response.getheaders():
                normalized = name.lower()
                if normalized not in RESPONSE_HEADERS:
                    continue
                if normalized in seen or "\r" in value or "\n" in value:
                    raise GatewayError(502, "header risposta evaluator non valido")
                seen.add(normalized)
                headers.append((name, value))
            # Small, bounded response is fully read before emitting HTTP 200,
            # so truncated native output becomes a gateway failure, not an ID.
            body = response.read(size + 1)
            if len(body) != size:
                raise GatewayError(502, "risposta evaluator incompleta")
            self.send_response(response.status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except GatewayError as error:
            self._error(error.status, error.message)
        except (socket.timeout, TimeoutError):
            self._error(504, "evaluator non disponibile entro il tempo previsto")
        except (OSError, http.client.HTTPException):
            self._error(502, "collegamento evaluator non disponibile")
        finally:
            if connection is not None:
                connection.close()
            device.lock.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="configurazione privata JSON")
    parser.add_argument("--check", action="store_true", help="verifica configurazione senza avviare server")
    parser.add_argument("--new-token", action="store_true", help="genera un token dispositivo e il suo digest")
    args = parser.parse_args()
    if args.new_token:
        if args.config or args.check:
            parser.error("--new-token non accetta altre opzioni")
        token = secrets.token_urlsafe(32)
        print(json.dumps({"token": token, "token_sha256": hashlib.sha256(token.encode()).hexdigest()}))
        return
    if args.config is None:
        parser.error("--config richiesto")
    try:
        config = Configuration.load(args.config)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(2, f"Configurazione non valida: {error}\n")
    if args.check:
        print("Configurazione valida; nessun servizio avviato.")
        return
    server = GatewayServer(config)
    print(f"Varco gateway su 127.0.0.1:{config.listen_port}; {len(config.devices)} dispositivi configurati. TLS richiesto sul proxy esterno.", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
