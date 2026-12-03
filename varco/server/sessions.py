"""Temporary demo rooms: a shared ordered gallery, independent device evaluators.

No secret key, image or plaintext query is accepted here. Enrollment templates
are plaintext by the existing engine's threat model. Tokens are only returned
at creation; private state stores hashes. This module never starts a server.
"""
from __future__ import annotations

import hashlib
import copy
import hmac
import io
import http.client
import json
import os
import re
import secrets
import threading
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from gateway import KEY_LIMIT, PROBE_LIMIT, STATUS_LIMIT, RESULT_LIMIT, RESPONSE_HEADERS, strict_json


class SessionError(Exception):
    """`code` is a stable identifier for clients; `message` is the Italian fallback text."""
    def __init__(self, status: int, message: str, code: str = 'error'):
        self.status, self.message, self.code = status, message, code
        super().__init__(message)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def identifier() -> str:
    return secrets.token_urlsafe(18)


def credential() -> str:
    return secrets.token_urlsafe(32)


def label(value, field: str, maximum=80) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise SessionError(400, f'{field} non valido', 'invalid_text')
    value = value.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise SessionError(400, f'{field} non valido', 'invalid_text')
    return value


def validate_presets(values, max_gallery=256):
    """Validate trusted, local catalog data; never accept presets from a phone."""
    result = {}
    for value in values:
        if not isinstance(value, dict) or value.get('schema') != 'varco-gallery-preset' or value.get('version') != 1:
            raise ValueError('schema preset non valido')
        preset_id = value.get('id')
        if not isinstance(preset_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', preset_id) or preset_id in result:
            raise ValueError('identificativo preset non valido o duplicato')
        name = label(value.get('name'), 'nome preset')
        description = value.get('description', '')
        if not isinstance(description, str) or len(description) > 500 or any(ord(ch) < 32 for ch in description):
            raise ValueError('descrizione preset non valida')
        inherited_threshold = value.get('threshold', 273)
        if type(inherited_threshold) is not int or inherited_threshold not in (4, 273):
            raise ValueError('soglia preset non supportata')
        entries = value.get('entries')
        if not isinstance(entries, list) or not 1 <= len(entries) <= max_gallery:
            raise ValueError('dimensione preset non valida')
        identities, names, prepared = set(), set(), []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError('entry preset non valida')
            identity_id, entry_name = entry.get('identity_id'), label(entry.get('name'), 'nome iscritto')
            if not isinstance(identity_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', identity_id) or identity_id in identities or entry_name in names:
                raise ValueError('identità preset duplicata o non valida')
            vector, threshold = entry.get('vector'), entry.get('threshold', inherited_threshold)
            if not isinstance(vector, list) or len(vector) != 512 or any(type(x) is not int or not -3 <= x <= 3 for x in vector) or not 0 < sum(x*x for x in vector) <= 1024:
                raise ValueError('vettore preset fuori dominio')
            if type(threshold) is not int or threshold not in (4, 273):
                raise ValueError('soglia entry preset non supportata')
            prepared.append({'identity_id': identity_id, 'name': entry_name, 'vector': vector.copy(), 'threshold': threshold})
            identities.add(identity_id)
            names.add(entry_name)
        credits_path = value.get('provenance', {}).get('credits_path') if isinstance(value.get('provenance'), dict) else None
        credits_sha = value.get('provenance', {}).get('credits_sha256') if credits_path else None
        if credits_path and (not isinstance(credits_sha, str) or not re.fullmatch(r'[a-f0-9]{64}', credits_sha)):
            raise ValueError('hash crediti preset mancante o non valido')
        if credits_path not in (None, '/public-gallery-credits.html'):
            raise ValueError('percorso crediti preset non consentito')
        result[preset_id] = {'id': preset_id, 'name': name, 'description': description, 'entries': prepared, 'credits_path': credits_path}
    return result


def load_presets(paths, max_gallery=256):
    values = []
    for filename in paths:
        path = Path(filename)
        if not path.is_absolute() or not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError('percorso o dimensione preset non validi')
        value = strict_json(path.read_text())
        provenance = value.get('provenance', {}) if isinstance(value, dict) else {}
        if isinstance(provenance, dict) and provenance.get('credits_path') == '/public-gallery-credits.html':
            credits = Path(__file__).resolve().parent/'static'/'public-gallery-credits.html'
            if not credits.is_file() or hashlib.sha256(credits.read_bytes()).hexdigest() != provenance.get('credits_sha256'):
                raise ValueError('pagina crediti preset mancante o modificata')
        values.append(value)
    return validate_presets(values, max_gallery)


@dataclass
class NativeResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes


class LoopbackAdapter:
    """Bounded native transport; evaluation key uploads are streamed, never buffered."""
    def __init__(self, timeout=180):
        self.timeout = timeout

    def request(self, port: int, method: str, path: str, body=b'', length=None) -> NativeResponse:
        if length is None:
            length = len(body)
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=self.timeout)
        try:
            connection.putrequest(method, path, skip_accept_encoding=True)
            connection.putheader('Content-Length', str(length))
            connection.putheader('Content-Type', 'application/octet-stream' if path != '/iscrivi' else 'text/plain')
            connection.putheader('Connection', 'close')
            connection.endheaders()
            if isinstance(body, bytes):
                connection.send(body)
            else:
                remaining = length
                while remaining:
                    chunk = body.read(min(65536, remaining))
                    if not chunk:
                        raise SessionError(400, 'caricamento incompleto', 'upload_incomplete')
                    connection.send(chunk)
                    remaining -= len(chunk)
            response = connection.getresponse()
            values = response.headers.get_all('Content-Length', [])
            if len(values) != 1 or not re.fullmatch(r'[0-9]{1,12}', values[0]) or response.headers.get_all('Transfer-Encoding'):
                raise SessionError(502, 'framing evaluator non valido', 'evaluator_error')
            limit = STATUS_LIMIT if path == '/stato' else RESULT_LIMIT
            size = int(values[0])
            if size > limit:
                raise SessionError(502, 'risposta evaluator troppo grande', 'evaluator_error')
            data = response.read(size + 1)
            if len(data) != size:
                raise SessionError(502, 'risposta evaluator incompleta', 'evaluator_error')
            headers, seen = [], set()
            if len(response.headers) > 64:
                raise SessionError(502, 'header evaluator non validi', 'evaluator_error')
            for name, value in response.getheaders():
                key = name.lower()
                if key in RESPONSE_HEADERS:
                    if key in seen or '\r' in value or '\n' in value:
                        raise SessionError(502, 'header evaluator non validi', 'evaluator_error')
                    seen.add(key)
                    headers.append((name, value))
            return NativeResponse(response.status, headers, data)
        except SessionError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise SessionError(502, 'evaluator non disponibile', 'evaluator_unavailable') from exc
        finally:
            connection.close()


@dataclass
class Member:
    member_id: str
    device_name: str
    token_hash: str
    role: str
    port: int | None = None
    approved: bool = False
    revoked: bool = False
    key_hash: str | None = None
    synced_version: int = -1
    epoch: int | None = None
    revision: int | None = None
    last_seen: float = 0.0  # Last authenticated request: polls count, so an open app stays present.


@dataclass
class Room:
    room_id: str
    name: str
    expires_at: float
    demo_hash: str
    members: dict[str, Member]
    gallery: list[dict] = field(default_factory=list)
    gallery_version: int = 0
    invites: dict[str, float] = field(default_factory=dict)
    closed: bool = False
    events: list[dict] = field(default_factory=list)
    active_invite: dict | None = None  # Raw invitation is RAM-only and short-lived.
    closed_at: float | None = None
    preset_id: str | None = None


class SessionManager:
    """Serialize native mutations while serving committed observer snapshots."""
    def __init__(self, ports, bootstrap_token_sha256, *, state_path=None,
                 threshold=273, ttl_seconds=7200, invite_ttl=120, adapter=None,
                 worker_pool=None, max_rooms=8, max_members=16, max_gallery=256,
                 clock=time.time, allow_public_creation=False, public_create_limit=5, presets=None,
                 idle_seconds=900):
        if not re.fullmatch(r'[0-9a-f]{64}', bootstrap_token_sha256):
            raise ValueError('bootstrap_token_sha256 non valido')
        if len(set(ports)) != len(ports) or not ports or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
            raise ValueError('pool evaluator non valido')
        if type(threshold) is not int or threshold != 273:
            raise ValueError('soglia non valida')
        self.ports = list(ports)
        self.bootstrap_hash = bootstrap_token_sha256
        self.threshold, self.ttl, self.invite_ttl = threshold, ttl_seconds, invite_ttl
        if type(allow_public_creation) is not bool or type(public_create_limit) is not int or not 1 <= public_create_limit <= 30:
            raise ValueError('policy creazione pubblica non valida')
        self.allow_public_creation, self.public_create_limit = allow_public_creation, public_create_limit
        self.public_creations = []
        self.presets = presets or {}
        self.max_rooms, self.max_members, self.max_gallery = max_rooms, max_members, max_gallery
        if type(idle_seconds) is not int or not 60 <= idle_seconds <= 86400:
            raise ValueError('idle_seconds non valido')
        self.idle_seconds = idle_seconds
        self.adapter = adapter or LoopbackAdapter()
        self.worker_pool = worker_pool
        self.clock, self.state_path = clock, Path(state_path) if state_path else None
        self.lock = threading.RLock()
        self._demo_lock = threading.Lock()
        # Members whose key is arriving: at most one spool each (a key is ~300 MB on disk).
        self._uploading = set()
        self._demo_snapshots = {}
        self.rooms: dict[str, Room] = {}
        self.leased: set[int] = set()
        if self.state_path and self.state_path.exists():
            self._load()
        self._publish_demo_snapshots()

    def _publish_demo_snapshots(self):
        # Called under the native admission lock. Observers never take that lock
        # or receive mutable room objects, template vectors or member credentials.
        snapshots = {}
        for room in self.rooms.values():
            snapshot = self._summary(room, observer=True)
            if room.closed:
                snapshot.update(ready=False, members=[], pending=[], gallery=[], invite=None)
            snapshots[room.demo_hash] = copy.deepcopy(snapshot)
        with self._demo_lock:
            self._demo_snapshots = snapshots

    def _save(self):
        # Publish revocations/closure even if persistence subsequently fails.
        self._publish_demo_snapshots()
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        rooms = []
        for room in self.rooms.values():
            data = vars(room).copy()
            data.pop('active_invite', None)
            data['members'] = {key: vars(value) for key, value in room.members.items()}
            rooms.append(data)
        payload = json.dumps({'schema': 1, 'leased': sorted(self.leased), 'rooms': rooms, 'public_creations': self.public_creations}, ensure_ascii=False).encode()
        stage = self.state_path.with_name(self.state_path.name + '.stage-' + identifier())
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'wb') as target:
                target.write(payload)
                target.flush()
                os.fsync(target.fileno())
            os.replace(stage, self.state_path)
            os.chmod(self.state_path, 0o600)
        finally:
            if stage.exists():
                stage.unlink()

    def _load(self):
        if self.state_path.stat().st_mode & 0o077 or self.state_path.stat().st_size > 128 * 1024 * 1024:
            raise ValueError('stato sessioni deve essere privato e limitato')
        data = strict_json(self.state_path.read_text())
        if data.get('schema') != 1:
            raise ValueError('schema stato sessioni non valido')
        self.leased = set(data['leased'])
        self.public_creations = data.get('public_creations', [])
        if not self.leased.issubset(set(self.ports)):
            raise ValueError('pool cambiato rispetto allo stato persistente')
        for value in data['rooms']:
            value['members'] = {key: Member(**member) for key, member in value['members'].items()}
            room = Room(**value)
            # Never trust worker-local state across a gateway restart. A GET
            # rechecks key binding and reconstructs the complete gallery.
            for member in room.members.values():
                member.synced_version = -1
                member.last_seen = self.clock()
            self.rooms[room.room_id] = room
        if self.worker_pool:
            # Ownership does not survive a gateway restart. Abruptly orphaned
            # workers may still exist; ManagedWorkerPool skips occupied ports
            # and never adopts/signals them. Obtain new owned workers lazily.
            for room in self.rooms.values():
                for member in room.members.values():
                    member.port = None
            self.leased.clear()

    def _event(self, room, kind, message):
        room.events.append({'kind': kind, 'message': message, 'time': self.clock()})
        room.events = room.events[-50:]

    def _release(self, member):
        if member.port is not None and self.worker_pool:
            port = member.port
            self.worker_pool.release(port)
            self.leased.discard(port)
        elif member.port is not None and member.key_hash is not None:
            # A preallocated evaluator stays retired/key-bound. Clear only the
            # gallery whose exact key binding still matches this member; never
            # reset an unrelated service that replaced the old port occupant.
            try:
                state = self._status(member.port)
                if state.get('chiave_sha256') == member.key_hash:
                    self.adapter.request(member.port, 'POST', '/reset', b'')
            except SessionError:
                pass  # Offline workers require operator cleanup; no false wipe guarantee.
        member.port = None
        member.synced_version = -1

    def _prune_closed(self):
        closed = [room for room in self.rooms.values() if room.closed]
        timestamp = lambda room: room.closed_at if room.closed_at is not None else room.expires_at
        expired = {room.room_id for room in closed if timestamp(room) + 600 <= self.clock()}
        remaining = sorted([room for room in closed if room.room_id not in expired], key=timestamp)
        expired.update(room.room_id for room in remaining[:-128])
        for room_id in expired:
            del self.rooms[room_id]
        return bool(expired)

    def _expire(self):
        changed = False
        for room in self.rooms.values():
            if not room.closed and room.expires_at <= self.clock():
                self._close(room)
                changed = True
            elif not room.closed:
                changed = self._release_idle(room) or changed
            room.invites = {key: expiry for key, expiry in room.invites.items() if expiry > self.clock()}
            if room.active_invite and room.active_invite['expires_at'] <= self.clock():
                room.active_invite = None
        changed = self._prune_closed() or changed
        if changed:
            self._save()

    def expire(self):
        with self.lock:
            self._expire()

    def _release_idle(self, room):
        # An owned worker holds a whole evaluation key; a device that stopped asking anything
        # (app closed or in background) gives it back. Its key pin stays: on return the device
        # gets a fresh empty worker and uploads the same key again, as after a worker restart.
        # Preallocated evaluators are retired on release, so they are never reclaimed here.
        if not self.worker_pool:
            return False
        released = False
        for member in room.members.values():
            if (member.port is not None and member.member_id not in self._uploading
                    and self.clock() - member.last_seen >= self.idle_seconds):
                self._release(member)
                self._event(room, 'idle_released', f'{member.device_name}: in pausa per inattività')
                released = True
        return released

    def _close(self, room):
        room.closed = True
        room.closed_at = self.clock()
        room.invites.clear()
        room.active_invite = None
        room.gallery.clear()
        self._publish_demo_snapshots()
        for member in room.members.values():
            member.revoked = True
            self._release(member)
        self._event(room, 'closed', 'Sessione terminata')

    def _allocate(self):
        if self.worker_pool:
            try:
                port = self.worker_pool.allocate()
            except Exception as exc:
                raise SessionError(503, 'nessun evaluator disponibile', 'evaluator_unavailable') from exc
            if port not in self.ports or port in self.leased:
                self.worker_pool.release(port)
                raise SessionError(503, 'pool evaluator non coerente', 'evaluator_error')
            self.leased.add(port)
            return port
        for port in self.ports:
            if port in self.leased:
                continue
            # Retire even unhealthy/non-pristine endpoints instead of ever
            # assigning an evaluator carrying a different person's key.
            self.leased.add(port)
            self._save()
            try:
                state = self._status(port)
                if state.get('chiave') is False and state.get('iscritti') == 0:
                    return port
            except SessionError:
                continue
        raise SessionError(503, 'pool evaluator esaurito; prepara nuovi evaluator dedicati', 'evaluator_pool_exhausted')

    def _auth(self, token, *, host=False):
        self._expire()
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', token):
            raise SessionError(401, 'autenticazione non valida', 'unauthorized')
        candidate, selected = digest(token), None
        for room in self.rooms.values():
            for member in room.members.values():
                if hmac.compare_digest(candidate, member.token_hash):
                    selected = room, member
        if selected is None:
            raise SessionError(401, 'autenticazione non valida', 'unauthorized')
        room, member = selected
        if room.closed or member.revoked:
            raise SessionError(410, 'sessione o partecipazione terminata', 'session_ended')
        if host and member.role != 'host':
            raise SessionError(403, 'azione riservata all’host', 'host_only')
        member.last_seen = self.clock()
        return room, member

    def _status(self, port):
        response = self.adapter.request(port, 'GET', '/stato')
        if response.status != 200:
            raise SessionError(502, 'stato evaluator non disponibile', 'evaluator_unavailable')
        try:
            state = strict_json(response.body.decode())
        except (UnicodeError, ValueError) as exc:
            raise SessionError(502, 'stato evaluator non valido', 'evaluator_error') from exc
        if not isinstance(state, dict) or type(state.get('chiave')) is not bool or type(state.get('iscritti')) is not int:
            raise SessionError(502, 'stato evaluator non valido', 'evaluator_error')
        if state['chiave'] and not re.fullmatch(r'[0-9a-f]{64}', state.get('chiave_sha256', '')):
            raise SessionError(502, 'fingerprint evaluator non valido', 'evaluator_error')
        return state

    def _member_port(self, member):
        if member.port is None:
            member.port = self._allocate()
            member.synced_version = -1
            self._save()
        return member.port

    def _sync(self, room, member, *, gallery=None, version=None):
        member.synced_version = -1
        port = self._member_port(member)
        state = self._status(port)
        if state['chiave'] is False:
            raise SessionError(409, 'carica la chiave di questo dispositivo', 'key_missing')
        if member.key_hash is not None and state['chiave_sha256'] != member.key_hash:
            raise SessionError(409, 'chiave evaluator diversa dalla chiave del dispositivo', 'key_mismatch')
        member.key_hash = state['chiave_sha256']
        selected = room.gallery if gallery is None else gallery
        target_version = room.gallery_version if version is None else version
        if self.adapter.request(port, 'POST', '/reset', b'').status != 200:
            raise SessionError(502, 'ripristino della galleria non riuscito', 'evaluator_error')
        for entry in selected:
            payload = (f"{entry['name']}\t{entry.get('threshold', self.threshold)}\n" + ' '.join(map(str, entry['vector']))).encode()
            response = self.adapter.request(port, 'POST', '/iscrivi', payload)
            if response.status != 200:
                raise SessionError(422, 'il motore ha rifiutato il template della galleria', 'template_rejected')
        state = self._status(port)
        if state.get('chiave_sha256') != member.key_hash or state.get('iscritti') != len(selected) or state.get('nomi') != [entry['name'] for entry in selected]:
            raise SessionError(502, 'replica della galleria non coerente', 'evaluator_error')
        if type(state.get('epoch')) is not int or type(state.get('revision')) is not int:
            raise SessionError(502, 'versione evaluator non valida', 'evaluator_error')
        member.epoch, member.revision = state['epoch'], state['revision']
        member.synced_version = target_version
        return state

    def _matches(self, room, member, state):
        return (state.get('chiave') is True and state.get('chiave_sha256') == member.key_hash
                and state.get('iscritti') == len(room.gallery)
                and state.get('nomi') == [entry['name'] for entry in room.gallery]
                and state.get('epoch') == member.epoch and state.get('revision') == member.revision
                and member.synced_version == room.gallery_version)

    def _summary(self, room, member=None, observer=False):
        members = [{'member_id': item.member_id, 'device_name': item.device_name,
                    'role': item.role, 'approved': item.approved,
                    'key_ready': item.key_hash is not None,
                    'paused': self.worker_pool is not None and item.key_hash is not None and item.port is None,
                    'synced_version': item.synced_version,
                    'ready': item.approved and not item.revoked and item.key_hash is not None and item.synced_version == room.gallery_version and bool(room.gallery)}
                   for item in room.members.values() if not item.revoked]
        if member is not None and not member.approved:
            members = [item for item in members if item['member_id'] == member.member_id]
        return {'room_id': room.room_id, 'name': room.name, 'closed': room.closed,
                'expires_at': room.expires_at, 'gallery_version': room.gallery_version, 'preset_id': room.preset_id,
                'max_gallery': self.max_gallery, 'max_members': self.max_members,
                'member_id': member.member_id if member else None,
                'role': member.role if member else 'observer',
                'ready': next((item['ready'] for item in members if member and item['member_id'] == member.member_id), False),
                'members': members, 'pending': [item for item in members if not item['approved']],
                'gallery': [{'identity_id': item['identity_id'], 'name': item['name']} for item in room.gallery] if observer or (member and member.approved) else [],
                'events': room.events if observer or (member and member.approved) else [], 'invite': room.active_invite if observer or (member and member.role == 'host') else None}

    def capabilities(self):
        return {'schema': 1, 'service': 'varco-demo', 'public_creation': self.allow_public_creation,
                'presets': [{'id': item['id'], 'name': item['name'], 'description': item['description'],
                             'count': len(item['entries']), 'credits_path': item.get('credits_path')} for item in self.presets.values()],
                'room_ttl_seconds': self.ttl, 'invite_ttl_seconds': self.invite_ttl,
                'idle_seconds': self.idle_seconds,
                'max_room_members': self.max_members, 'max_gallery': self.max_gallery}

    def create(self, bootstrap_token, name, device_name, preset_id=None):
        with self.lock:
            self._expire()
            operator = isinstance(bootstrap_token, str) and hmac.compare_digest(digest(bootstrap_token), self.bootstrap_hash)
            if not operator and (not self.allow_public_creation or bootstrap_token not in ('', None)):
                raise SessionError(401, 'creazione sessioni non autorizzata', 'creation_unauthorized')
            if sum(not room.closed for room in self.rooms.values()) >= self.max_rooms:
                raise SessionError(503, 'numero massimo di sessioni raggiunto', 'too_many_sessions')
            name, device_name = label(name, 'nome sessione'), label(device_name, 'nome dispositivo')
            if preset_id is not None and (not isinstance(preset_id, str) or preset_id not in self.presets):
                raise SessionError(400, 'preset non disponibile', 'preset_unavailable')
            if not operator:
                self.public_creations = [stamp for stamp in self.public_creations if stamp > self.clock() - 60]
                if len(self.public_creations) >= self.public_create_limit:
                    raise SessionError(429, 'troppe nuove sessioni; riprova tra un minuto', 'rate_limited')
                self.public_creations.append(self.clock())
                self._save()  # Count attempts before any worker allocation.
            token, demo = credential(), credential()
            member = Member(identifier(), device_name, digest(token), 'host', self._allocate(), True, last_seen=self.clock())
            room = Room(identifier(), name, self.clock() + self.ttl, digest(demo), {member.member_id: member})
            if preset_id is not None:
                room.preset_id = preset_id
                room.gallery = copy.deepcopy(self.presets[preset_id]['entries'])
                room.gallery_version = 1
            self.rooms[room.room_id] = room
            self._event(room, 'created', 'Sessione creata')
            self._save()
            return {'room_id': room.room_id, 'member_id': member.member_id, 'member_token': token,
                    'role': 'host', 'demo_token': demo, 'session': self._summary(room, member)}

    def state(self, token):
        with self.lock:
            room, member = self._auth(token)
            return self._summary(room, member)

    def demo(self, token):
        candidate = digest(token) if isinstance(token, str) else ''
        with self._demo_lock:
            selected = None
            for token_hash, snapshot in self._demo_snapshots.items():
                if hmac.compare_digest(candidate, token_hash):
                    selected = copy.deepcopy(snapshot)
            if selected is None:
                raise SessionError(401, 'autenticazione non valida', 'unauthorized')
        now = self.clock()
        if selected['expires_at'] <= now:
            # A long native operation may defer housekeeping. Expiration still
            # takes effect immediately for this read-only observer response.
            selected.update(closed=True, ready=False, members=[], pending=[],
                            gallery=[], invite=None)
        elif selected.get('invite') and selected['invite']['expires_at'] <= now:
            selected['invite'] = None
        return selected

    def invite(self, token):
        with self.lock:
            room, _ = self._auth(token, host=True)
            raw = credential()
            room.invites.clear()  # One active QR; regeneration invalidates older invitations.
            result = {'invite': raw, 'expires_at': min(room.expires_at, self.clock() + self.invite_ttl), 'room_id': room.room_id}
            room.invites[digest(raw)] = result['expires_at']
            room.active_invite = result
            self._save()
            # Relative too: a device whose clock differs from the server's still counts down correctly.
            return dict(result, expires_in=max(0.0, result['expires_at'] - self.clock()))

    def join(self, invite, device_name):
        with self.lock:
            self._expire()
            if not isinstance(invite, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', invite):
                raise SessionError(410, 'invito non valido o scaduto', 'invite_invalid')
            candidate, selected = digest(invite), None
            for room in self.rooms.values():
                for key, expiry in room.invites.items():
                    if hmac.compare_digest(key, candidate) and expiry > self.clock() and not room.closed:
                        selected = room, key
            if selected is None:
                raise SessionError(410, 'invito non valido o scaduto', 'invite_invalid')
            room, key = selected
            if sum(not member.revoked for member in room.members.values()) >= self.max_members:
                raise SessionError(409, 'sessione completa', 'session_full')
            device_name = label(device_name, 'nome dispositivo')
            del room.invites[key]
            room.active_invite = None
            token = credential()
            member = Member(identifier(), device_name, digest(token), 'pending', last_seen=self.clock())
            room.members[member.member_id] = member
            self._event(room, 'join_requested', 'Richiesta di partecipazione ricevuta')
            self._save()
            return {'room_id': room.room_id, 'member_id': member.member_id, 'member_token': token,
                    'role': 'pending', 'session': self._summary(room, member)}

    def approve(self, token, member_id):
        with self.lock:
            room, host = self._auth(token, host=True)
            member = room.members.get(member_id)
            if member is None or member.revoked:
                raise SessionError(404, 'partecipante non disponibile', 'member_not_found')
            if not member.approved:
                member.port = self._allocate()
                member.approved, member.role = True, 'member'
                self._event(room, 'approved', 'Partecipante approvato')
                self._save()
            return self._summary(room, host)

    def revoke(self, token, member_id):
        with self.lock:
            room, host = self._auth(token, host=True)
            member = room.members.get(member_id)
            if member is None or member.role == 'host':
                raise SessionError(400, 'partecipante non revocabile', 'member_not_revocable')
            member.revoked = True
            self._publish_demo_snapshots()
            self._release(member)
            self._event(room, 'revoked', 'Partecipazione revocata')
            self._save()
            return self._summary(room, host)

    def leave(self, token):
        with self.lock:
            room, member = self._auth(token)
            if member.role == 'host':
                self._close(room)
            else:
                member.revoked = True
                self._publish_demo_snapshots()
                self._release(member)
                self._event(room, 'left', 'Un partecipante ha lasciato la sessione')
            self._prune_closed()
            self._save()
            return {'ok': True}

    def close(self, token):
        with self.lock:
            room, _ = self._auth(token, host=True)
            self._close(room)
            self._prune_closed()
            self._save()
            return {'ok': True}

    def enroll(self, token, identity_id, name, vector):
        with self.lock:
            room, host = self._auth(token, host=True)
            identity_id, name = label(identity_id, 'identità', 64), label(name, 'nome')
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', identity_id):
                raise SessionError(400, 'identità non valida', 'invalid_identity')
            if not isinstance(vector, list) or len(vector) != 512 or any(type(value) is not int or not -3 <= value <= 3 for value in vector):
                raise SessionError(400, 'template non valido', 'template_invalid')
            if not any(vector) or sum(value * value for value in vector) > 1024:
                raise SessionError(400, 'norma del template fuori dal dominio ammesso', 'template_out_of_domain')
            if any(item['name'] == name and item['identity_id'] != identity_id for item in room.gallery):
                raise SessionError(409, 'nome già presente nella sessione', 'duplicate_name')
            proposed = [entry.copy() for entry in room.gallery]
            entry = {'identity_id': identity_id, 'name': name, 'vector': vector.copy(), 'threshold': self.threshold}
            index = next((i for i, value in enumerate(proposed) if value['identity_id'] == identity_id), None)
            if index is None:
                if len(proposed) >= self.max_gallery:
                    raise SessionError(409, 'galleria completa', 'gallery_full')
                proposed.append(entry)
            else:
                proposed[index] = entry
            return self._commit_gallery(room, host, proposed, 'enrolled', 'Galleria aggiornata')

    def unenroll(self, token, identity_id):
        with self.lock:
            room, host = self._auth(token, host=True)
            if not isinstance(identity_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', identity_id):
                raise SessionError(400, 'identità non valida', 'invalid_identity')
            proposed = [entry.copy() for entry in room.gallery if entry['identity_id'] != identity_id]
            if len(proposed) == len(room.gallery):
                raise SessionError(404, 'volto non presente nella galleria', 'identity_not_found')
            return self._commit_gallery(room, host, proposed, 'removed', 'Volto rimosso dalla galleria')

    def _commit_gallery(self, room, host, proposed, kind, message):
        version = room.gallery_version + 1
        # Native admission validates score/geometry before canonical commit.
        # On rejection restore the old roster; failures keep worker stale.
        try:
            self._sync(room, host, gallery=proposed, version=version)
        except SessionError:
            try:
                self._sync(room, host)
            except SessionError:
                host.synced_version = -1
            self._save()
            raise
        room.gallery, room.gallery_version = proposed, version
        self._save()
        for member in room.members.values():
            if member is host or not member.approved or member.revoked or member.key_hash is None:
                continue
            try:
                self._sync(room, member)
            except SessionError:
                member.synced_version = -1
        self._event(room, kind, message)
        self._save()
        return self._summary(room, host)

    def _admit(self, token, method, path):
        room, member = self._auth(token)
        if not member.approved:
            raise SessionError(403, 'attendi l’approvazione dell’host', 'awaiting_approval')
        if (method, path) not in [('GET', '/stato'), ('POST', '/chiave'), ('POST', '/varco')]:
            raise SessionError(404, 'percorso non disponibile', 'not_found')
        return room, member, self._member_port(member)

    def _provision(self, token, body, length):
        if length is None:
            length = len(body)
        with self.lock:
            _, member, _ = self._admit(token, 'POST', '/chiave')
            if not 0 < length <= KEY_LIMIT:
                raise SessionError(413, 'chiave troppo grande o vuota', 'payload_too_large')
            if member.member_id in self._uploading:
                raise SessionError(409, 'caricamento della chiave già in corso', 'upload_in_progress')
            self._uploading.add(member.member_id)
        try:
            return self._receive_key(token, body, length)
        finally:
            with self.lock:
                self._uploading.discard(member.member_id)

    def _receive_key(self, token, body, length):
        # Hash a bounded private disk spool BEFORE touching native key
        # state. A restarted empty worker must not accept a different
        # family and become poisoned when this member already has a pin.
        # Received outside the lock: a phone sends ~300 MB at its own pace,
        # and every other request (polls, host actions, other rooms) would wait.
        spool_dir = self.state_path.parent if self.state_path else None
        with tempfile.TemporaryFile(dir=spool_dir) as spool:
            hasher = hashlib.sha256()
            reader = io.BytesIO(body) if isinstance(body, bytes) else body
            remaining = length
            while remaining:
                try:
                    chunk = reader.read(min(65536, remaining))
                except (OSError, TimeoutError) as exc:
                    # The phone's connection, too slow or dropped: not the evaluator.
                    raise SessionError(400, 'caricamento incompleto', 'upload_incomplete') from exc
                if not chunk:
                    raise SessionError(400, 'caricamento incompleto', 'upload_incomplete')
                spool.write(chunk)
                hasher.update(chunk)
                remaining -= len(chunk)
            actual_hash = hasher.hexdigest()
            with self.lock:
                # Admitted again: the session may have ended, or the member left, meanwhile.
                room, member, port = self._admit(token, 'POST', '/chiave')
                if member.key_hash is not None and actual_hash != member.key_hash:
                    raise SessionError(409, 'le chiavi del dispositivo non possono essere sostituite', 'keys_immutable')
                spool.seek(0)
                response = self.adapter.request(port, 'POST', '/chiave', spool, length)
                if response.status == 200:
                    state = self._status(port)
                    if state.get('chiave') is not True or state.get('chiave_sha256') != actual_hash:
                        member.synced_version = -1
                        raise SessionError(502, 'fingerprint della chiave caricata non coerente', 'key_mismatch')
                    member.key_hash = actual_hash
                    self._sync(room, member)
                    self._event(room, 'key_ready', 'Dispositivo preparato')
                    self._save()
                return response

    def forward(self, token, method, path, body=b'', length=None):
        if (method, path) == ('POST', '/chiave'):
            return self._provision(token, body, length)
        with self.lock:
            room, member, port = self._admit(token, method, path)
            state = self._status(port)
            if state['chiave']:
                if not self._matches(room, member, state):
                    self._sync(room, member)
                    self._save()
                    if path == '/varco':
                        raise SessionError(409, 'galleria aggiornata; aggiorna lo stato e riprova', 'gallery_changed')
                    state = self._status(port)
            else:
                member.synced_version = -1
                if path == '/varco':
                    raise SessionError(409, 'prepara la chiave di questo dispositivo', 'key_missing')
            if path == '/stato':
                return NativeResponse(200, [('Content-Type', 'application/json')], json.dumps(state).encode())
            if not room.gallery or member.synced_version != room.gallery_version:
                raise SessionError(409, 'galleria non pronta', 'gallery_not_ready')
            if length is None:
                length = len(body)
            if not 0 < length <= PROBE_LIMIT:
                raise SessionError(413, 'richiesta troppo grande o vuota', 'payload_too_large')
            self._event(room, 'evaluating', 'Elaborazione cifrata in corso')
            try:
                self._save()
                started = time.monotonic()
                response = self.adapter.request(port, method, path, body, length)
            except Exception:
                self._event(room, 'evaluation_failed', 'Richiesta cifrata non completata')
                # Keep the observer accurate even if the initial save failed;
                # preserve the original error rather than attempting another write.
                self._publish_demo_snapshots()
                raise
            if response.status == 200:
                self._event(room, 'evaluated', 'Richiesta cifrata elaborata')
                room.events[-1]['duration_ms'] = round((time.monotonic() - started) * 1000, 3)
                for name, value in response.headers:
                    if name.lower() in ('x-tempo-ms', 'x-pbs', 'x-pfks', 'x-ks') and re.fullmatch(r'[0-9]+(?:\.[0-9]+)?', value):
                        room.events[-1][name.lower().replace('-', '_')] = float(value)
            else:
                self._event(room, 'evaluation_failed', 'Richiesta cifrata non completata')
            self._save()
            return response
