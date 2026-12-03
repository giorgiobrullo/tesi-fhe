"""Loopback HTTP regressions with a blocked synthetic evaluator, never FHE."""
import contextlib
import http.client
import json
import threading
import time
import unittest

from session_server import SessionServer
from sessions import SessionError, SessionManager, digest
from test_sessions import Adapter, BOOTSTRAP


class BlockingAdapter(Adapter):
    def __init__(self):
        super().__init__([19001])
        self.block_path = None
        self.entered = threading.Event()
        self.release = threading.Event()

    def request(self, port, method, path, body=b'', length=None):
        if path == self.block_path:
            self.entered.set()
            if not self.release.wait(5):
                raise RuntimeError('synthetic evaluator cleanup deadline exceeded')
        return super().request(port, method, path, body, length)


class ObservedSessionServer(SessionServer):
    def __init__(self, manager, adapter):
        super().__init__(manager, port=0)
        self.adapter = adapter
        self.housekeeping_entered = threading.Event()
        self.first_request = True

    def process_request(self, request, client_address):
        super().process_request(request, client_address)
        if self.first_request:
            self.first_request = False
            # Ensure the long request holds the manager lock before the accept
            # loop reaches housekeeping, rather than relying on thread timing.
            self.adapter.entered.wait(1)

    def service_actions(self):
        if self.adapter.entered.is_set() and not self.adapter.release.is_set():
            self.housekeeping_entered.set()
        super().service_actions()


class SessionResponsivenessTests(unittest.TestCase):
    def request(self, server, method, path, body=None, token=None, timeout=1):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=timeout)
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    @contextlib.contextmanager
    def blocked_operation(self, operation, *, clock=time.time):
        adapter = BlockingAdapter()
        manager = SessionManager([19001], digest(BOOTSTRAP), adapter=adapter, clock=clock)
        host = manager.create(BOOTSTRAP, 'Synthetic room', 'Synthetic device')
        token = host['member_token']
        if operation == '/varco':
            manager.forward(token, 'POST', '/chiave', b'synthetic-public-evaluation-key')
            manager.enroll(token, 'synthetic-person', 'Synthetic person', [1] * 100 + [0] * 412)
        manager.invite(token)
        adapter.block_path = operation
        server = ObservedSessionServer(manager, adapter)
        serving = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        result, errors = [], []

        def long_request():
            try:
                # The outer test releases the evaluator before this longer
                # response deadline; public requests use the shorter deadline.
                result.append(self.request(server, 'POST', operation,
                                           body=b'synthetic-payload', token=token, timeout=5))
            except BaseException as error:
                errors.append(error)

        operation_thread = threading.Thread(target=long_request)
        serving.start()
        operation_thread.start()
        try:
            self.assertTrue(adapter.entered.wait(1), 'request did not reach synthetic evaluator')
            self.assertTrue(server.housekeeping_entered.wait(1), 'accept loop did not attempt housekeeping')
            yield manager, host, server
            self.assertFalse(adapter.release.is_set())
            self.assertTrue(operation_thread.is_alive())
        finally:
            adapter.release.set()
            operation_thread.join(3)
            server.shutdown()
            server.server_close()
            serving.join(3)
        self.assertFalse(operation_thread.is_alive())
        self.assertFalse(serving.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(result[0][0], 200)

    def check_public_routes_during_operation(self, operation):
        with self.blocked_operation(operation) as (_, host, server):
            for path in ('/', '/static/session-demo.js', '/capabilities'):
                with self.subTest(operation=operation, path=path):
                    self.assertEqual(self.request(server, 'GET', path)[0], 200)
            status, body = self.request(server, 'GET', '/session/demo', token=host['demo_token'])
            self.assertEqual(status, 200)
            snapshot = json.loads(body)
            self.assertEqual(snapshot['role'], 'observer')
            self.assertIsNone(snapshot['member_id'])
            expected = [{'identity_id': 'synthetic-person', 'name': 'Synthetic person'}] if operation == '/varco' else []
            self.assertEqual(snapshot['gallery'], expected)
            self.assertNotIn(host['member_token'].encode(), body)
            self.assertNotIn(b'"vector"', body)
            self.assertNotIn(b'"key_hash"', body)
            if operation == '/varco':
                self.assertEqual(snapshot['events'][-1]['kind'], 'evaluating')
            for kind, unauthorized in [('absent', None), ('invalid', 'x' * 43), ('member', host['member_token'])]:
                with self.subTest(unauthorized=kind):
                    self.assertEqual(self.request(server, 'GET', '/session/demo', token=unauthorized)[0], 401)

    def test_public_routes_remain_available_during_key_upload(self):
        self.check_public_routes_during_operation('/chiave')

    def test_public_routes_remain_available_during_encrypted_query(self):
        self.check_public_routes_during_operation('/varco')

    def test_observer_enforces_invite_and_room_expiry_during_native_query(self):
        now = [1000.0]
        with self.blocked_operation('/varco', clock=lambda: now[0]) as (_, host, server):
            now[0] += 121
            status, body = self.request(server, 'GET', '/session/demo', token=host['demo_token'])
            self.assertEqual(status, 200)
            snapshot = json.loads(body)
            self.assertIsNone(snapshot['invite'])
            self.assertFalse(snapshot['closed'])
            now[0] += 7200
            status, body = self.request(server, 'GET', '/session/demo', token=host['demo_token'])
            self.assertEqual(status, 200)
            snapshot = json.loads(body)
            self.assertTrue(snapshot['closed'])
            for field in ('gallery', 'members', 'pending'):
                self.assertEqual(snapshot[field], [])
            self.assertIsNone(snapshot['invite'])

    def test_observer_snapshot_is_independent_and_other_api_serialization_remains(self):
        with self.blocked_operation('/varco') as (manager, host, _):
            original = manager.demo(host['demo_token'])
            changed = manager.demo(host['demo_token'])
            changed['events'][-1]['message'] = 'modified copy'
            changed['gallery'][0]['name'] = 'modified copy'
            changed['members'][0]['device_name'] = 'modified copy'
            changed['invite']['invite'] = 'modified copy'
            self.assertEqual(manager.demo(host['demo_token']), original)
            acquired = manager.lock.acquire(blocking=False)
            if acquired:
                manager.lock.release()
            self.assertFalse(acquired, 'crypto admission lock must remain held')
            with self.assertRaises(SessionError) as error:
                manager.demo(host['member_token'])
            self.assertEqual(error.exception.status, 401)

    def test_closed_snapshot_is_visible_before_native_release_finishes(self):
        adapter = BlockingAdapter()
        manager = SessionManager([19001], digest(BOOTSTRAP), adapter=adapter)
        host = manager.create(BOOTSTRAP, 'Synthetic room', 'Synthetic device')
        manager.forward(host['member_token'], 'POST', '/chiave', b'synthetic-public-evaluation-key')
        manager.enroll(host['member_token'], 'synthetic-person', 'Synthetic person', [1] * 100 + [0] * 412)
        manager.invite(host['member_token'])
        adapter.block_path = '/reset'
        close = threading.Thread(target=manager.close, args=(host['member_token'],))
        snapshots = []
        observer = threading.Thread(target=lambda: snapshots.append(manager.demo(host['demo_token'])))
        close.start()
        try:
            self.assertTrue(adapter.entered.wait(1))
            observer.start()
            observer.join(1)
            self.assertFalse(observer.is_alive(), 'observer waited for native release')
            self.assertTrue(snapshots[0]['closed'])
            for field in ('gallery', 'members', 'pending'):
                self.assertEqual(snapshots[0][field], [])
            self.assertIsNone(snapshots[0]['invite'])
        finally:
            adapter.release.set()
            close.join(3)
            if observer.ident is not None:
                observer.join(3)
        self.assertFalse(close.is_alive())

    def test_expiry_cleanup_never_blocks_accept_loop_or_server_close(self):
        now = [1000.0]
        adapter = BlockingAdapter()
        manager = SessionManager([19001], digest(BOOTSTRAP), adapter=adapter, clock=lambda: now[0])
        host = manager.create(BOOTSTRAP, 'Synthetic room', 'Synthetic device')
        manager.forward(host['member_token'], 'POST', '/chiave', b'synthetic-public-evaluation-key')
        manager.enroll(host['member_token'], 'synthetic-person', 'Synthetic person', [1] * 100 + [0] * 412)
        manager.invite(host['member_token'])
        adapter.block_path = '/reset'
        now[0] += 7201
        server = SessionServer(manager, port=0)
        serving = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        closed = threading.Event()

        def close_server():
            server.server_close()
            closed.set()

        closing = threading.Thread(target=close_server)
        serving.start()
        try:
            self.assertTrue(adapter.entered.wait(1), 'expiry did not reach synthetic worker cleanup')
            for path in ('/', '/static/session-demo.js', '/capabilities'):
                with self.subTest(path=path):
                    self.assertEqual(self.request(server, 'GET', path)[0], 200)
            status, body = self.request(server, 'GET', '/session/demo', token=host['demo_token'])
            self.assertEqual(status, 200)
            snapshot = json.loads(body)
            self.assertTrue(snapshot['closed'])
            for field in ('gallery', 'members', 'pending'):
                self.assertEqual(snapshot[field], [])
            self.assertIsNone(snapshot['invite'])
            housekeeping = server._housekeeping_thread
            self.assertTrue(housekeeping.is_alive())
            for _ in range(10):
                server.service_actions()
                self.assertIs(server._housekeeping_thread, housekeeping)
            server.shutdown()
            closing.start()
            self.assertTrue(closed.wait(2), 'server_close waited indefinitely for worker cleanup')
            self.assertTrue(housekeeping.is_alive(), 'synthetic cleanup was unexpectedly released')
            server.service_actions()
            self.assertIs(server._housekeeping_thread, housekeeping)
        finally:
            adapter.release.set()
            server.shutdown()
            server.server_close()
            serving.join(3)
            if closing.ident is not None:
                closing.join(3)
            if server._housekeeping_thread:
                server._housekeeping_thread.join(3)
        self.assertFalse(serving.is_alive())
        self.assertFalse(server._housekeeping_thread.is_alive())


if __name__ == '__main__':
    unittest.main()
