"""Observer failure-boundary regressions with synthetic workers, no sockets/FHE."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from sessions import SessionError, SessionManager, digest
from test_sessions import Adapter, BOOTSTRAP


class FailingReleasePool:
    def __init__(self, ports):
        self.available = iter(ports)
        self.failure = RuntimeError('synthetic owned-worker release failure')
        self.released = []

    def allocate(self):
        return next(self.available)

    def release(self, port):
        self.released.append(port)
        raise self.failure


class ObserverFailureTests(unittest.TestCase):
    def setUp(self):
        self.ports = [19001, 19002]
        self.adapter = Adapter(self.ports)
        self.pool = FailingReleasePool(self.ports)
        self.manager = SessionManager(
            self.ports, digest(BOOTSTRAP), adapter=self.adapter, worker_pool=self.pool)
        self.host = self.manager.create(BOOTSTRAP, 'Synthetic room', 'Synthetic host')
        self.token = self.host['member_token']
        self.manager.forward(self.token, 'POST', '/chiave', b'synthetic-public-key-host')
        self.manager.enroll(
            self.token, 'synthetic-person', 'Synthetic person', [1] * 100 + [0] * 412)

    def observer(self):
        return self.manager.demo(self.host['demo_token'])

    def assert_terminal_failure(self):
        snapshot = self.observer()
        self.assertEqual(snapshot['events'][-1]['kind'], 'evaluation_failed')
        self.assertEqual([event['kind'] for event in snapshot['events'][-2:]],
                         ['evaluating', 'evaluation_failed'])
        self.assertNotIn(self.token, json.dumps(snapshot))
        self.assertNotIn(self.host['demo_token'], json.dumps(snapshot))

    def approved_guest(self):
        invitation = self.manager.invite(self.token)
        guest = self.manager.join(invitation['invite'], 'Synthetic guest')
        self.manager.approve(self.token, guest['member_id'])
        self.manager.forward(
            guest['member_token'], 'POST', '/chiave', b'synthetic-public-key-guest')
        self.assertEqual(len(self.observer()['members']), 2)
        return guest

    def assert_revoked_guest_hidden_and_denied(self, guest):
        snapshot = self.observer()
        self.assertEqual([member['member_id'] for member in snapshot['members']],
                         [self.host['member_id']])
        self.assertEqual(snapshot['pending'], [])
        encoded = json.dumps(snapshot)
        for private_value in (guest['member_id'], guest['member_token'], 'Synthetic guest'):
            self.assertNotIn(private_value, encoded)
        for operation in (
            lambda: self.manager.state(guest['member_token']),
            lambda: self.manager.forward(guest['member_token'], 'GET', '/stato'),
        ):
            with self.assertRaises(SessionError) as rejected:
                operation()
            self.assertEqual(rejected.exception.status, 410)

    def test_initial_persistence_failure_never_starts_query_and_publishes_terminal_event(self):
        failure = OSError(5, 'synthetic persistence failure')
        with tempfile.TemporaryDirectory() as temporary:
            self.manager.state_path = Path(temporary) / 'state.json'
            # The real _save publishes its snapshot, then fails before creating
            # the stage file. Retrying persistence would mask the original fault.
            with mock.patch('sessions.os.open', side_effect=failure) as opening:
                with self.assertRaises(OSError) as raised:
                    self.manager.forward(self.token, 'POST', '/varco', b'synthetic-query')
                self.assertIs(raised.exception, failure)
                opening.assert_called_once()
                self.assert_terminal_failure()
            self.assertEqual(list(Path(temporary).iterdir()), [])
        self.assertEqual(self.adapter.queries, [])

    def test_native_failure_preserves_original_error_and_does_not_retry_persistence(self):
        failure = SessionError(502, 'synthetic evaluator transport failure')
        original_request = self.adapter.request

        def failing_query(port, method, path, body=b'', length=None):
            if path == '/varco':
                raise failure
            return original_request(port, method, path, body, length)

        with mock.patch.object(self.adapter, 'request', side_effect=failing_query):
            with mock.patch.object(self.manager, '_save', wraps=self.manager._save) as saving:
                with self.assertRaises(SessionError) as raised:
                    self.manager.forward(self.token, 'POST', '/varco', b'synthetic-query')
                self.assertIs(raised.exception, failure)
                saving.assert_called_once()
        self.assert_terminal_failure()

    def test_revoke_hides_guest_and_denies_auth_even_when_worker_release_fails(self):
        guest = self.approved_guest()
        with self.assertRaises(RuntimeError) as raised:
            self.manager.revoke(self.token, guest['member_id'])
        self.assertIs(raised.exception, self.pool.failure)
        self.assertEqual(len(self.pool.released), 1)
        self.assert_revoked_guest_hidden_and_denied(guest)

    def test_guest_leave_hides_guest_and_denies_auth_even_when_worker_release_fails(self):
        guest = self.approved_guest()
        with self.assertRaises(RuntimeError) as raised:
            self.manager.leave(guest['member_token'])
        self.assertIs(raised.exception, self.pool.failure)
        self.assertEqual(len(self.pool.released), 1)
        self.assert_revoked_guest_hidden_and_denied(guest)


if __name__ == '__main__':
    unittest.main()
