#!/usr/bin/env python3
"""Session service: the room API, the observer page and the native transport.

It serves on loopback behind an HTTPS proxy. Each participant's /stato, /chiave and
/varco are forwarded to that participant's own varco-server worker; the HTTP framing
and the bounded forwarding come from gateway.py.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import logging
import logging.handlers
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from gateway import GatewayServer, Handler, GatewayError, KEY_LIMIT, PROBE_LIMIT, strict_json
from sessions import SessionManager, SessionError, NativeResponse, load_presets

STATIC = Path(__file__).resolve().parent / 'static'
JSON_LIMIT = 65536
# Room API: route -> handler(manager, token, json body).
CONTROL = {
    ('POST', '/sessions'): lambda m, t, d: m.create(t, d.get('name'), d.get('device_name'), d.get('preset_id')),
    ('POST', '/sessions/join'): lambda m, t, d: m.join(d.get('invite'), d.get('device_name')),
    ('GET', '/capabilities'): lambda m, t, d: m.capabilities(),
    ('GET', '/session'): lambda m, t, d: m.state(t),
    ('GET', '/session/demo'): lambda m, t, d: m.demo(t),
    ('POST', '/session/invites'): lambda m, t, d: m.invite(t),
    ('POST', '/session/approve'): lambda m, t, d: m.approve(t, d.get('member_id')),
    ('POST', '/session/revoke'): lambda m, t, d: m.revoke(t, d.get('member_id')),
    ('POST', '/session/enroll'): lambda m, t, d: m.enroll(t, d.get('identity_id'), d.get('name'), d.get('vector')),
    ('POST', '/session/unenroll'): lambda m, t, d: m.unenroll(t, d.get('identity_id')),
    ('POST', '/session/leave'): lambda m, t, d: m.leave(t),
    ('POST', '/session/close'): lambda m, t, d: m.close(t),
}
# Native routes forwarded to the participant's worker, with their body limits.
DATA = {('GET', '/stato'): 0, ('POST', '/chiave'): KEY_LIMIT, ('POST', '/varco'): PROBE_LIMIT}
# Activity log: one JSON line per request, without tokens, bodies, faces or keys.
# Successful polls are skipped. Files rotate at midnight UTC and are kept 30 days.
ACTIVITY = logging.getLogger('varco.activity')
POLLS = {('GET', '/session'), ('GET', '/session/demo'), ('GET', '/stato')}


def setup_activity_log(directory: Path):
    directory.mkdir(mode=0o700, exist_ok=True)
    handler = logging.handlers.TimedRotatingFileHandler(directory / 'activity.log', when='midnight',
                                                        backupCount=30, utc=True, encoding='utf-8')
    handler.setFormatter(logging.Formatter('%(message)s'))
    ACTIVITY.addHandler(handler)
    ACTIVITY.setLevel(logging.INFO)
    ACTIVITY.propagate = False


STATIC_PATHS = {'/', '/demo', '/public-gallery-credits.html', '/static/session-demo.js',
                '/static/session-demo.css', '/static/qr.js'}


class SessionServer(GatewayServer):
    def __init__(self, manager, *, port=9040, allowed_origins=(), public_origin=None):
        self.manager = manager
        self.public_origin = public_origin
        self.allowed_origins = set(allowed_origins)
        # upload_timeout bounds the whole body: a 307 MB key needs about 1.4 Mbit/s to arrive in 30 minutes,
        # while client_timeout still drops a connection that sends nothing for 20 s.
        self.configuration = SimpleNamespace(client_timeout=20, upload_timeout=1800, upstream_timeout=180)
        self.slots = threading.BoundedSemaphore(8)
        self._housekeeping_lock = threading.Lock()
        self._housekeeping_stopping = threading.Event()
        self._housekeeping_thread = None
        http.server.HTTPServer.__init__(self, ('127.0.0.1', port), SessionHandler)

    def service_actions(self):
        # The accept loop only starts one owned sweeper. Expiry itself may wait
        # for worker cleanup or persistence, so it must never run on this loop.
        with self._housekeeping_lock:
            if self._housekeeping_stopping.is_set():
                return
            if self._housekeeping_thread and self._housekeeping_thread.is_alive():
                return
            self._housekeeping_thread = threading.Thread(target=self._expire_idle_sessions, daemon=True)
            self._housekeeping_thread.start()

    def _expire_idle_sessions(self):
        while not self._housekeeping_stopping.is_set():
            if self.manager.lock.acquire(blocking=False):
                try:
                    self.manager.expire()
                except Exception:
                    # Retry on the next sweep without logging private state.
                    pass
                finally:
                    self.manager.lock.release()
            self._housekeeping_stopping.wait(0.5)

    def server_close(self):
        with self._housekeeping_lock:
            self._housekeeping_stopping.set()
            housekeeping = self._housekeeping_thread
        super().server_close()
        if housekeeping and housekeeping is not threading.current_thread():
            housekeeping.join(timeout=1)


class SessionHandler(Handler):
    def log_request(self, code='-', size='-'):
        try:
            route = (self.command, self.path)
            known = route in CONTROL or route in DATA or self.command == 'GET' and self.path in STATIC_PATHS
            status = int(code) if str(code).isdigit() else 0
            if route in POLLS and status == 200:
                return
            authorization = self.headers.get('Authorization', '') if self.headers else ''
            started = getattr(self, '_activity_started', None)
            entry = {
                'ts': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                'method': self.command,
                'path': self.path if known else 'other',
                'status': status,
                'ms': round((time.monotonic() - started) * 1000) if started else None,
                'bytes_in': int(self.headers.get('Content-Length') or 0) if self.headers else 0,
                # Short fingerprint to group requests of one device; the token is not stored.
                'session': hashlib.sha256(authorization[7:].encode()).hexdigest()[:10] if authorization.startswith('Bearer ') else None,
                'ua': (self.headers.get('User-Agent') or '')[:120] if self.headers else '',
            }
            ACTIVITY.info(json.dumps(entry, ensure_ascii=False))
        except Exception:
            pass

    def handle_expect_100(self):
        # Validate framing/auth before accepting large bodies; streaming upload
        # subsequently authenticates again under the session admission lock.
        try:
            self._session_headers()
        except (SessionError, GatewayError) as error:
            self._error(error.status, error.message, getattr(error, 'code', None))
            return False
        self.send_response_only(100)
        self.end_headers()
        return True

    def _session_headers(self):
        if len(self.headers.get_all('Host', [])) != 1:
            raise SessionError(400, 'header Host non valido', 'bad_request')
        if len(self.headers) > 64 or sum(len(k) + len(v) + 4 for k, v in self.headers.items()) > 16384:
            raise SessionError(431, 'header troppo grandi', 'bad_request')
        if self.headers.get_all('Transfer-Encoding'):
            raise SessionError(400, 'usare Content-Length', 'bad_request')
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) > 1 or lengths and not re.fullmatch(r'[0-9]{1,12}', lengths[0]):
            raise SessionError(400, 'Content-Length non valido', 'bad_request')
        if self.command == 'POST' and not lengths:
            raise SessionError(411, 'Content-Length richiesto', 'bad_request')
        length = int(lengths[0]) if lengths else 0
        route = self.command, self.path
        static = self.command == 'GET' and self.path in STATIC_PATHS
        if not static and route not in CONTROL and route not in DATA:
            raise SessionError(404, 'percorso non disponibile', 'not_found')
        maximum = DATA[route] if route in DATA else JSON_LIMIT if self.command == 'POST' else 0
        if length > maximum:
            raise SessionError(413, 'corpo della richiesta troppo grande', 'payload_too_large')
        if self.command == 'GET' and length:
            raise SessionError(400, 'GET senza corpo richiesto', 'bad_request')
        origins = self.headers.get_all('Origin', [])
        if len(origins) > 1 or origins and origins[0] not in self.server.allowed_origins:
            raise SessionError(403, 'origine non consentita', 'forbidden_origin')
        if self.headers.get('Sec-Fetch-Site') not in (None, 'same-origin', 'none'):
            raise SessionError(403, 'accesso cross-site non consentito', 'forbidden_origin')
        authorizations = self.headers.get_all('Authorization', [])
        token = ''
        if authorizations:
            if len(authorizations) != 1 or not authorizations[0].startswith('Bearer '):
                raise SessionError(401, 'autenticazione non valida', 'unauthorized')
            token = authorizations[0][7:]
        public_route = route in [('POST', '/sessions/join'), ('GET', '/capabilities')]
        public_create = route == ('POST', '/sessions') and self.server.manager.allow_public_creation
        if not static and not public_route and not public_create and not token:
            raise SessionError(401, 'autenticazione richiesta', 'unauthorized')
        if route in DATA:
            # Authorize before consuming the large evaluation-key stream.
            state = self.server.manager.state(token)
            if state['role'] == 'pending':
                raise SessionError(403, 'attendi l’approvazione dell’host', 'awaiting_approval')
        return token, length, static

    def _reply(self, status, data, content_type='application/json; charset=utf-8', headers=()):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
        self.close_connection = True
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header('Connection', 'close')
        for name, value in headers:
            if name.lower() != 'content-type':
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _proxy(self):
        self._activity_started = time.monotonic()
        self.close_connection = True
        try:
            token, length, static = self._session_headers()
            manager = self.server.manager
            if static:
                name = 'index.html' if self.path in ('/', '/demo') else self.path.removeprefix('/static/').lstrip('/')
                path = STATIC / name
                if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
                    raise SessionError(404, 'pagina non disponibile', 'not_found')
                mime = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8'}[path.suffix]
                self._reply(200, path.read_bytes(), mime)
                return
            if hasattr(self, '_read_deadline'):
                self._read_deadline.deadline = time.monotonic() + self.server.configuration.upload_timeout
            if (self.command, self.path) in DATA:
                response = manager.forward(token, self.command, self.path, self.rfile, length)
                mime = next((value for name, value in response.headers if name.lower() == 'content-type'), 'application/octet-stream')
                self._reply(response.status, response.body, mime, response.headers)
                return
            data = {}
            if self.command == 'POST':
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise SessionError(400, 'corpo incompleto', 'bad_request')
                try:
                    data = strict_json(raw.decode()) if raw else {}
                except (ValueError, UnicodeError) as exc:
                    raise SessionError(400, 'JSON non valido', 'bad_request') from exc
                if not isinstance(data, dict):
                    raise SessionError(400, 'oggetto JSON richiesto', 'bad_request')
            handler = CONTROL.get((self.command, self.path))
            if handler is None:
                raise SessionError(404, 'percorso non disponibile', 'not_found')
            result = handler(manager, token, data)
            self._reply(200, result)
        except (SessionError, GatewayError) as error:
            self._error(error.status, error.message, getattr(error, 'code', None))
        except (OSError, TimeoutError):
            self._error(502, 'collegamento temporaneamente non disponibile', 'evaluator_unavailable')
        except Exception:
            self._error(500, 'operazione non completata', 'internal_error')


def load_configuration(path):
    if path.stat().st_mode & 0o077 or path.stat().st_size > 65536:
        raise ValueError('configurazione privata richiesta: chmod600')
    config = strict_json(path.read_text())
    allowed = {'bootstrap_token_sha256', 'evaluator_ports', 'evaluator_binary', 'worker_run_dir', 'state_path', 'threshold', 'listen_port', 'public_origin', 'ttl_seconds', 'invite_ttl_seconds', 'max_rooms', 'max_members', 'max_gallery', 'allow_public_creation', 'public_create_limit_per_minute', 'gallery_presets', 'idle_seconds'}
    if not isinstance(config, dict) or set(config) - allowed:
        raise ValueError('campi configurazione non validi')
    if 'state_path' not in config or not Path(config['state_path']).is_absolute():
        raise ValueError('state_path assoluto richiesto')
    origin = config.get('public_origin')
    if origin:
        from urllib.parse import urlparse
        url = urlparse(origin)
        if url.scheme != 'https' or not url.hostname or url.username or url.password or url.query or url.fragment or url.path:
            raise ValueError('public_origin HTTPS senza percorso richiesto')
    port = config.get('listen_port', 9040)
    ports = config.get('evaluator_ports', [])
    if type(port) is not int or not 1 <= port <= 65535 or port in ports:
        raise ValueError('listen_port non valido')
    for field, default, maximum in [('ttl_seconds',7200,86400), ('invite_ttl_seconds',120,600), ('max_rooms',8,64), ('max_members',16,64), ('max_gallery',256,3374), ('idle_seconds',900,86400)]:
        value = config.get(field, default)
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f'{field} non valido')
    if type(config.get('allow_public_creation', False)) is not bool:
        raise ValueError('allow_public_creation deve essere booleano')
    public_limit = config.get('public_create_limit_per_minute', 5)
    if type(public_limit) is not int or not 1 <= public_limit <= 30:
        raise ValueError('public_create_limit_per_minute non valido')
    paths = config.get('gallery_presets', [])
    if not isinstance(paths, list) or len(paths) > 16 or not all(isinstance(path, str) for path in paths):
        raise ValueError('gallery_presets non valido')
    # File validation is read-only; no remote download or generated placeholders.
    load_presets(paths, config.get('max_gallery', 256))
    return config


def manager_options(config):
    """SessionManager arguments shared by the server and the read-only --check."""
    max_gallery = config.get('max_gallery', 256)
    return dict(threshold=config.get('threshold', 273), ttl_seconds=config.get('ttl_seconds', 7200),
                invite_ttl=config.get('invite_ttl_seconds', 120), max_rooms=config.get('max_rooms', 8),
                max_members=config.get('max_members', 16), max_gallery=max_gallery,
                allow_public_creation=config.get('allow_public_creation', False),
                public_create_limit=config.get('public_create_limit_per_minute', 5),
                idle_seconds=config.get('idle_seconds', 900),
                presets=load_presets(config.get('gallery_presets', []), max_gallery))


def make_manager(config):
    pool = None
    if config.get('evaluator_binary'):
        from worker_pool import ManagedWorkerPool
        pool = ManagedWorkerPool(binary=Path(config['evaluator_binary']), ports=config['evaluator_ports'],
                                 threshold=config.get('threshold', 273),
                                 run_dir=Path(config.get('worker_run_dir', str(Path(config['state_path']).parent / 'workers'))))
    return SessionManager(config['evaluator_ports'], config['bootstrap_token_sha256'],
                          state_path=config['state_path'], worker_pool=pool, **manager_options(config))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    config = load_configuration(args.config)
    # --check is read-only: validates fields without pool/process/state side effects.
    if args.check:
        SessionManager(config['evaluator_ports'], config['bootstrap_token_sha256'], **manager_options(config))
        print('Configurazione sessioni valida')
        return
    setup_activity_log(Path(config['state_path']).parent / 'logs')
    manager = make_manager(config)
    server = SessionServer(manager, port=config.get('listen_port',9040),
                           allowed_origins=[config['public_origin']] if config.get('public_origin') else [],
                           public_origin=config.get('public_origin'))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if manager.worker_pool:
            manager.worker_pool.close()


if __name__ == '__main__':
    main()
