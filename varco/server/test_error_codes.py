"""Every session-server error carries a stable code that both mobile apps know how to explain."""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
SWIFT = ROOT.parent / 'ios' / 'Varco' / 'Services' / 'ServerErrorCode.swift'
KOTLIN = ROOT.parent / 'android' / 'app' / 'src' / 'main' / 'java' / 'it' / 'tesifhe' / 'varco' / 'session' / 'ServerErrorCode.kt'


def server_codes():
    codes, uncoded = set(), []
    for name in ('sessions.py', 'session_server.py'):
        source = (ROOT / name).read_text(encoding='utf-8')
        for call in re.findall(r"SessionError\(\d+, f?'[^']*'(?:, '([a-z_]+)')?\)", source):
            (codes.add(call) if call else uncoded.append(name))
        codes.update(re.findall(r"self\._error\(\d+, '[^']*', '([a-z_]+)'\)", source))
    return codes, uncoded


def swift_codes():
    source = SWIFT.read_text(encoding='utf-8')
    explicit = set(re.findall(r'case \w+ = "([a-z_]+)"', source))
    implicit = set(re.findall(r'^    case ([a-z]+)$', source, re.M))
    return explicit | implicit


def kotlin_codes():
    return set(re.findall(r'^    [A-Z_]+\("([a-z_]+)", ', KOTLIN.read_text(encoding='utf-8'), re.M))


class ErrorCodeContract(unittest.TestCase):
    def test_every_error_has_a_code(self):
        _, uncoded = server_codes()
        self.assertEqual(uncoded, [])

    def test_app_explains_every_code(self):
        codes, _ = server_codes()
        self.assertTrue(codes)
        self.assertEqual(sorted(codes - swift_codes()), [])
        self.assertEqual(sorted(codes - kotlin_codes()), [])

    def test_error_body_carries_code(self):
        from gateway import Handler

        class Probe(Handler):
            def __init__(self):
                self.sent, self.headers_out = b'', []
                self.wfile = self

            def write(self, data):
                self.sent += data

            def send_response(self, status):
                self.status = status

            def send_header(self, key, value):
                self.headers_out.append((key, value))

            def end_headers(self):
                pass

        probe = Probe()
        probe._error(409, 'nome già presente nella sessione', 'duplicate_name')
        self.assertEqual(json.loads(probe.sent), {'errore': 'nome già presente nella sessione', 'code': 'duplicate_name'})


if __name__ == '__main__':
    unittest.main()
