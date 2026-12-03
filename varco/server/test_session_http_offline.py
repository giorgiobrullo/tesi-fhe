"""Exercise the actual HTTP room handler on memory streams, not sockets/TLS/FHE."""
import io
import json
import unittest
import tempfile
import contextlib
from pathlib import Path
from unittest import mock
from types import SimpleNamespace

from test_gateway_offline import header_message, MemorySocket, RecordingBody
from test_sessions import Adapter, BOOTSTRAP
from sessions import SessionManager, digest
from session_server import SessionHandler

class SessionHandlerTests(unittest.TestCase):
    def setUp(self):
        self.manager=SessionManager([19001,19002],digest(BOOTSTRAP),adapter=Adapter([19001,19002]))
    def perform(self,method,path,data=None,token=None,extra=(),raw=None):
        body=raw if raw is not None else json.dumps(data or {}).encode() if method=='POST' else b''
        handler=object.__new__(SessionHandler)
        handler.command,handler.path=method,path
        handler.request_version='HTTP/1.1';handler.requestline=f'{method} {path} HTTP/1.1'
        handler.client_address=('127.0.0.1',0);handler.close_connection=False
        handler.server=SimpleNamespace(manager=self.manager,allowed_origins={'https://demo.example'},configuration=SimpleNamespace(upload_timeout=120))
        handler.connection=MemorySocket();handler.rfile=RecordingBody(body);handler.wfile=io.BytesIO()
        headers=[('Host','demo.example')]
        if token:headers.append(('Authorization','Bearer '+token))
        if method=='POST':headers.append(('Content-Length',str(len(body))))
        handler.headers=header_message(headers+list(extra));handler._proxy()
        head,result=handler.wfile.getvalue().split(b'\r\n\r\n',1)
        status=int(head.split(b' ',2)[1])
        response_headers=header_message([line.decode().split(': ',1) for line in head.split(b'\r\n')[1:]])
        try:result=json.loads(result)
        except ValueError:pass
        return status,response_headers,result
    def create(self):
        code,_,host=self.perform('POST','/sessions',{'name':'Room','device_name':'Host'},BOOTSTRAP)
        self.assertEqual(code,200);return host
    def test_real_routes_create_invite_pending_approval_and_stream_key(self):
        host=self.create();token=host['member_token']
        code,_,invite=self.perform('POST','/session/invites',{},token);self.assertEqual(code,200)
        code,_,guest=self.perform('POST','/sessions/join',{'invite':invite['invite'],'device_name':'Guest'});self.assertEqual(code,200)
        self.assertEqual(self.perform('GET','/stato',token=guest['member_token'])[0],403)
        self.assertEqual(self.perform('POST','/session/approve',{'member_id':guest['member_id']},token)[0],200)
        self.assertEqual(self.perform('POST','/chiave',token=guest['member_token'],raw=b'fixture-key')[0],200)
        code,_,state=self.perform('GET','/stato',token=guest['member_token']);self.assertEqual(code,200);self.assertTrue(state['chiave'])
    def test_unenroll_route_removes_face_and_reports_code(self):
        host=self.create();token=host['member_token']
        self.assertEqual(self.perform('POST','/chiave',token=token,raw=b'fixture-key')[0],200)
        code,_,state=self.perform('POST','/session/enroll',{'identity_id':'alice','name':'Alice','vector':[1]*100+[0]*412},token)
        self.assertEqual(code,200);self.assertEqual(len(state['gallery']),1)
        code,_,state=self.perform('POST','/session/unenroll',{'identity_id':'alice'},token)
        self.assertEqual(code,200);self.assertEqual(state['gallery'],[])
        code,_,error=self.perform('POST','/session/unenroll',{'identity_id':'alice'},token)
        self.assertEqual((code,error['code']),(404,'identity_not_found'))
    def test_observer_scope_no_mutation_and_no_template_disclosure(self):
        host=self.create()
        code,headers,state=self.perform('GET','/session/demo',token=host['demo_token'])
        self.assertEqual(code,200);self.assertEqual(state['role'],'observer')
        self.assertEqual(headers['Cache-Control'],'no-store')
        self.assertEqual(headers['Referrer-Policy'],'no-referrer')
        self.assertIn("script-src 'self'",headers['Content-Security-Policy'])
        self.assertEqual(self.perform('POST','/session/close',{},host['demo_token'])[0],401)
    def test_auth_bounded_framing_duplicate_json_and_route_aliases(self):
        self.assertEqual(self.perform('GET','/session')[0],401)
        self.assertEqual(self.perform('POST','/sessions',token=BOOTSTRAP,raw=b'{"name":"a","name":"b"}')[0],400)
        self.assertEqual(self.perform('POST','/sessions',token=BOOTSTRAP,raw=b'[')[0],400)
        self.assertEqual(self.perform('POST','/sessions',token=BOOTSTRAP,raw=b'x'*65537)[0],413)
        self.assertEqual(self.perform('GET','/session?token=secret',token='x'*43)[0],404)
        self.assertEqual(self.perform('POST','/sessions',token=BOOTSTRAP,extra=[('Transfer-Encoding','chunked')])[0],400)
        self.assertEqual(self.perform('POST','/sessions',token=BOOTSTRAP,extra=[('Content-Length','1')])[0],400)
    def test_same_origin_browser_allowed_cross_site_denied(self):
        host=self.create()
        self.assertEqual(self.perform('GET','/session/demo',token=host['demo_token'],extra=[('Origin','https://demo.example'),('Sec-Fetch-Site','same-origin')])[0],200)
        self.assertEqual(self.perform('GET','/session/demo',token=host['demo_token'],extra=[('Origin','https://evil.example')])[0],403)
        self.assertEqual(self.perform('GET','/session/demo',token=host['demo_token'],extra=[('Sec-Fetch-Site','cross-site')])[0],403)
    def test_public_capabilities_and_opt_in_tokenless_create(self):
        code,_,capabilities=self.perform('GET','/capabilities')
        self.assertEqual(code,200);self.assertFalse(capabilities['public_creation']);self.assertEqual(capabilities['presets'],[])
        self.assertEqual(self.perform('POST','/sessions',{'name':'Room','device_name':'Phone'})[0],401)
        self.manager.allow_public_creation=True
        code,_,host=self.perform('POST','/sessions',{'name':'Room','device_name':'Phone','preset_id':None})
        self.assertEqual(code,200);self.assertEqual(host['role'],'host')
        self.assertEqual(self.perform('POST','/sessions',{'name':'Room','device_name':'Phone','preset_id':'missing'})[0],400)

    def test_credits_are_public_allowlisted_and_other_files_are_not_served(self):
        import session_server
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'public-gallery-credits.html').write_text('<html>Licensed sources</html>')
            (root/'private.json').write_text('private')
            with mock.patch.object(session_server,'STATIC',root):
                code,headers,body=self.perform('GET','/public-gallery-credits.html')
                self.assertEqual(code,200)
                self.assertIn('text/html',headers['Content-Type'])
                self.assertIn(b'Licensed sources',body)
                for path in ['/private.json','/static/private.json','/static/../private.json']:
                    self.assertEqual(self.perform('GET',path)[0],404)
                self.assertEqual(self.perform('GET','/public-gallery-credits.html',extra=[('Origin','https://evil.example')])[0],403)

    def test_check_validates_real_presets_and_public_policy_without_side_effects(self):
        import session_server
        directory=Path(__file__).resolve().parent
        presets=[str(directory/'presets'/f'digiface-{size}.json') for size in (12,32,64,128)]
        if not all(Path(path).exists() for path in presets):
            self.skipTest('curated preset files not installed')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);state=root/'private-state'/'sessions.json';config=root/'config.json'
            data={'bootstrap_token_sha256':digest(BOOTSTRAP),'evaluator_ports':[19001,19002],
                  'state_path':str(state),'worker_run_dir':str(root/'workers'),'threshold':273,
                  'allow_public_creation':True,'public_create_limit_per_minute':5,'gallery_presets':presets,
                  'public_origin':'https://demo.example'}
            config.write_text(json.dumps(data));config.chmod(0o600)
            before=config.read_bytes()
            with mock.patch('sys.argv',['session_server.py','--config',str(config),'--check']),mock.patch.object(session_server,'make_manager') as manager,contextlib.redirect_stdout(io.StringIO()):
                session_server.main()
            manager.assert_not_called()
            self.assertFalse(state.parent.exists());self.assertFalse((root/'workers').exists());self.assertEqual(config.read_bytes(),before)
            loaded=session_server.load_configuration(config)
            self.assertTrue(loaded['allow_public_creation']);self.assertEqual(loaded['public_create_limit_per_minute'],5)
            for changes in [{'allow_public_creation':1},{'public_create_limit_per_minute':0},{'public_create_limit_per_minute':31},{'gallery_presets':['https://remote.example/fake.json']}]:
                config.write_text(json.dumps(dict(data,**changes)))
                with self.assertRaises(ValueError):session_server.load_configuration(config)

    def test_unexposed_native_admin_and_external_assets_rejected(self):
        host=self.create()
        for path in ['/reset','/iscrivi','/static/../sessions.py','/static/vendor.js','/demo?token=anything']:
            self.assertEqual(self.perform('GET',path,token=host['member_token'])[0],404)

if __name__=='__main__':unittest.main()
