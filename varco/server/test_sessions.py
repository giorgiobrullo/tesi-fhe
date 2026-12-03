"""Offline state/authorization/replication tests. No HTTP socket, keygen or FHE."""
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from sessions import SessionManager, SessionError, NativeResponse, digest, validate_presets, load_presets

BOOTSTRAP = 'test-only-bootstrap-credential-not-for-deployment'

class Adapter:
    def __init__(self, ports):
        self.states = {p: {'chiave': False, 'chiave_sha256': None, 'iscritti': 0,
                           'nomi': [], 'epoch': p, 'revision': 0} for p in ports}
        self.enrollments = {p: [] for p in ports}
        self.fail_enroll = set()
        self.queries = []
    def request(self, port, method, path, body=b'', length=None):
        state = self.states[port]
        if not isinstance(body, bytes):
            body = body.read(length)
        def result(status=200, data=None):
            return NativeResponse(status, [('Content-Type','application/json')], json.dumps(state if data is None else data).encode())
        if path == '/stato':
            return result()
        if path == '/chiave':
            key = hashlib.sha256(body).hexdigest()
            if state['chiave'] and state['chiave_sha256'] != key:
                return result(409, {'errore':'different key'})
            state.update(chiave=True, chiave_sha256=key)
            return result(data={'ok':True})
        if path == '/reset':
            state.update(iscritti=0, nomi=[], revision=state['revision']+1)
            self.enrollments[port] = []
            return result(data={'ok':True})
        if path == '/iscrivi':
            if port in self.fail_enroll:
                return result(400, {'errore':'rejected'})
            header, vector = body.decode().split('\n')
            name, threshold = header.split('\t')
            self.enrollments[port].append((name,int(threshold),[int(v) for v in vector.split()]))
            state['nomi'].append(name)
            state.update(iscritti=len(state['nomi']), revision=state['revision']+1)
            return result(data={'ok':True})
        if path == '/varco':
            self.queries.append((port,body))
            return NativeResponse(200, [('Content-Type','application/octet-stream'),('X-Tempo-Ms','1.5')], b'opaque-test-output')
        raise AssertionError(path)

class SessionTests(unittest.TestCase):
    def setUp(self):
        self.ports = [19001,19002,19003,19004,19005]
        self.adapter = Adapter(self.ports)
        self.now = [1000.0]
        self.manager = SessionManager(self.ports,digest(BOOTSTRAP),adapter=self.adapter,clock=lambda:self.now[0])
        self.host = self.manager.create(BOOTSTRAP,'Room','Host')
        self.token = self.host['member_token']
    def error(self,status,operation,*args):
        with self.assertRaises(SessionError) as got:
            operation(*args)
        self.assertEqual(got.exception.status,status)
    def member(self):
        invite = self.manager.invite(self.token)
        guest = self.manager.join(invite['invite'],'Guest')
        self.manager.approve(self.token,guest['member_id'])
        return guest
    def key(self,token,value):
        return self.manager.forward(token,'POST','/chiave',io.BytesIO(value),len(value))
    def enroll(self,identity='alice',name='Alice'):
        return self.manager.enroll(self.token,identity,name,[1]*100+[0]*412)
    def test_two_independent_keys_same_ordered_gallery_and_query_routing(self):
        guest = self.member()
        self.key(self.token,b'host-key')
        self.key(guest['member_token'],b'guest-key')
        self.enroll()
        self.enroll('bob','Bob')
        host_member=self.manager.rooms[self.host['room_id']].members[self.host['member_id']]
        guest_member=self.manager.rooms[self.host['room_id']].members[guest['member_id']]
        self.assertNotEqual(host_member.port,guest_member.port)
        self.assertNotEqual(host_member.key_hash,guest_member.key_hash)
        self.assertEqual(self.adapter.enrollments[host_member.port],self.adapter.enrollments[guest_member.port])
        self.assertEqual([v[0] for v in self.adapter.enrollments[host_member.port]],['Alice','Bob'])
        self.assertEqual(self.adapter.enrollments[host_member.port][0][1],273)
        self.manager.forward(guest['member_token'],'POST','/varco',b'ciphertext')
        self.assertEqual(self.adapter.queries,[(guest_member.port,b'ciphertext')])
    def test_one_use_invite_concurrent_claim_and_host_approval(self):
        invite=self.manager.invite(self.token)['invite']; results=[]
        def join():
            try:results.append(self.manager.join(invite,'Guest'))
            except SessionError as e:results.append(e.status)
        threads=[threading.Thread(target=join) for _ in range(2)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(sum(isinstance(r,dict) for r in results),1)
        self.assertIn(410,results)
        guest=next(r for r in results if isinstance(r,dict))
        self.error(403,self.manager.forward,guest['member_token'],'GET','/stato')
        self.error(403,self.manager.invite,guest['member_token'])
        self.manager.approve(self.token,guest['member_id'])
        self.assertEqual(self.manager.state(guest['member_token'])['role'],'member')
    def test_expired_and_replaced_invites_are_rejected(self):
        first=self.manager.invite(self.token)['invite']
        second=self.manager.invite(self.token)['invite']
        self.error(410,self.manager.join,first,'Guest')
        self.now[0]+=121
        self.error(410,self.manager.join,second,'Guest')
    def test_observer_cannot_mutate_or_access_crypto_data(self):
        observer=self.host['demo_token']
        self.assertEqual(self.manager.demo(observer)['role'],'observer')
        self.error(401,self.manager.invite,observer)
        self.error(401,self.manager.forward,observer,'GET','/stato')
        self.assertNotIn(self.token,json.dumps(self.manager.demo(observer)))
    def test_cross_room_approval_and_guest_enrollment_denied(self):
        guest=self.member(); other=self.manager.create(BOOTSTRAP,'Other','Other host')
        self.error(404,self.manager.approve,other['member_token'],guest['member_id'])
        self.error(403,self.manager.enroll,guest['member_token'],'id','Name',[1]*512)
    def test_partial_replica_never_serves_query(self):
        guest=self.member();self.key(self.token,b'one');self.key(guest['member_token'],b'two')
        room=self.manager.rooms[self.host['room_id']];member=room.members[guest['member_id']]
        self.adapter.fail_enroll.add(member.port)
        state=self.enroll()
        self.assertFalse(next(m['ready'] for m in state['members'] if m['member_id']==guest['member_id']))
        self.error(422,self.manager.forward,guest['member_token'],'POST','/varco',b'ciphertext')
        self.assertEqual(self.adapter.queries,[])
        self.adapter.fail_enroll.clear()
        self.manager.forward(guest['member_token'],'GET','/stato')
        self.assertTrue(self.manager.state(guest['member_token'])['ready'])
    def test_stale_native_revision_repairs_but_rejects_old_query(self):
        self.key(self.token,b'key');self.enroll()
        room=self.manager.rooms[self.host['room_id']];member=room.members[self.host['member_id']]
        self.adapter.states[member.port]['revision']+=1
        self.error(409,self.manager.forward,self.token,'POST','/varco',b'ciphertext')
        self.assertEqual(self.adapter.queries,[])
        self.manager.forward(self.token,'GET','/stato')
        self.manager.forward(self.token,'POST','/varco',b'new-query')
        self.assertEqual(len(self.adapter.queries),1)
    def test_rename_preserves_gallery_order_and_replays(self):
        self.key(self.token,b'key');self.enroll();self.enroll('bob','Bob');state=self.enroll('alice','Alicia')
        self.assertEqual([v['name'] for v in state['gallery']],['Alicia','Bob'])
        self.error(409,self.manager.enroll,self.token,'charlie','Bob',[1]*512)
    def test_unenroll_removes_one_face_on_every_replica(self):
        guest=self.member();self.key(self.token,b'one');self.key(guest['member_token'],b'two')
        self.enroll();self.enroll('bob','Bob');self.enroll('carol','Carol')
        room=self.manager.rooms[self.host['room_id']];member=room.members[guest['member_id']]
        state=self.manager.unenroll(self.token,'bob')
        self.assertEqual([v['name'] for v in state['gallery']],['Alice','Carol'])
        self.assertEqual(state['gallery_version'],4)
        self.assertEqual([v[0] for v in self.adapter.enrollments[member.port]],['Alice','Carol'])
        self.assertTrue(self.manager.state(guest['member_token'])['ready'])
        self.assertEqual(state['events'][-1]['kind'],'removed')
        self.enroll('bob','Bob')
        self.assertEqual([v['name'] for v in room.gallery],['Alice','Carol','Bob'])
    def test_unenroll_last_face_leaves_room_not_ready(self):
        self.key(self.token,b'key');self.enroll()
        state=self.manager.unenroll(self.token,'alice')
        self.assertEqual(state['gallery'],[]);self.assertFalse(state['ready'])
        self.error(409,self.manager.forward,self.token,'POST','/varco',b'ciphertext')
    def test_unenroll_is_host_only_and_rejects_unknown_identity(self):
        guest=self.member();self.key(self.token,b'key');self.enroll()
        self.error(403,self.manager.unenroll,guest['member_token'],'alice')
        self.error(404,self.manager.unenroll,self.token,'nobody')
        for bad in ['', 'a/b', None, 'x'*65, ['alice']]:
            self.error(400,self.manager.unenroll,self.token,bad)
        self.assertEqual(len(self.manager.rooms[self.host['room_id']].gallery),1)
    def test_rejected_unenroll_restores_previous_snapshot(self):
        self.key(self.token,b'key');self.enroll();self.enroll('bob','Bob')
        room=self.manager.rooms[self.host['room_id']];member=room.members[self.host['member_id']]
        self.adapter.fail_enroll.add(member.port)
        self.error(422,self.manager.unenroll,self.token,'alice')
        self.assertEqual([v['name'] for v in room.gallery],['Alice','Bob'])
        self.assertEqual(room.gallery_version,2)
    def test_input_bounds_and_protocol_injection(self):
        self.key(self.token,b'key')
        for name in ['x\ny','x\ty','']:
            self.error(400,self.manager.enroll,self.token,'alice',name,[1]*512)
        for vector in [[1]*511,[True]*512,[4]*512,[0]*512,[3]*512]:
            self.error(400,self.manager.enroll,self.token,'alice','Alice',vector)
    def test_revoke_close_expiry_and_leased_workers_not_reused(self):
        guest=self.member();self.key(guest['member_token'],b'key')
        self.manager.revoke(self.token,guest['member_id'])
        self.error(410,self.manager.state,guest['member_token'])
        self.manager.close(self.token)
        self.error(410,self.manager.forward,self.token,'GET','/stato')
        self.assertTrue(self.manager.demo(self.host['demo_token'])['closed'])
        self.assertEqual(self.manager.demo(self.host['demo_token'])['gallery'],[])
        new=self.manager.create(BOOTSTRAP,'Again','Host')
        port=self.manager.rooms[new['room_id']].members[new['member_id']].port
        self.assertNotIn(port,self.ports[:2])
        self.now[0]+=7201
        self.error(410,self.manager.state,new['member_token'])
    def test_persistent_state_contains_only_token_hashes_and_revalidates_workers(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'rooms.json'
            manager=SessionManager(self.ports,digest(BOOTSTRAP),adapter=Adapter(self.ports),state_path=path,clock=lambda:self.now[0])
            host=manager.create(BOOTSTRAP,'Private','Host')
            raw=path.read_text()
            self.assertNotIn(host['member_token'],raw);self.assertNotIn(host['demo_token'],raw)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            restored=SessionManager(self.ports,digest(BOOTSTRAP),adapter=manager.adapter,state_path=path,clock=lambda:self.now[0])
            self.assertEqual(restored.state(host['member_token'])['room_id'],host['room_id'])
            self.assertEqual(restored.leased,manager.leased)
    def test_prebound_worker_is_never_assigned(self):
        adapter=Adapter([19010,19011]);adapter.states[19010].update(chiave=True,chiave_sha256='a'*64)
        manager=SessionManager([19010,19011],digest(BOOTSTRAP),adapter=adapter)
        host=manager.create(BOOTSTRAP,'Room','Host')
        self.assertEqual(manager.rooms[host['room_id']].members[host['member_id']].port,19011)
        self.assertEqual(manager.leased,{19010,19011})
    def test_expiry_sweep_releases_only_owned_workers_without_requests(self):
        class Pool:
            def __init__(self):self.released=[]
            def allocate(self):return 19020
            def release(self,port):self.released.append(port)
        pool=Pool();adapter=Adapter([19020])
        manager=SessionManager([19020],digest(BOOTSTRAP),adapter=adapter,worker_pool=pool,clock=lambda:self.now[0])
        host=manager.create(BOOTSTRAP,'Room','Host')
        self.now[0]+=7201
        manager.expire()
        self.assertEqual(pool.released,[19020])
        self.assertTrue(manager.rooms[host['room_id']].closed)
        manager.expire()
        self.assertEqual(pool.released,[19020])
    def _idle_manager(self, ports=(19030,19031)):
        adapter=Adapter(list(ports))
        class Pool:
            """Owned workers: a released port comes back as a fresh worker without key or gallery."""
            def __init__(self):self.free=list(ports);self.released=[]
            def allocate(self):
                if not self.free:raise RuntimeError('full')
                return self.free.pop(0)
            def release(self,port):
                self.released.append(port);self.free.append(port)
                adapter.states[port]={'chiave':False,'chiave_sha256':None,'iscritti':0,'nomi':[],'epoch':port+len(self.released),'revision':0}
        pool=Pool()
        manager=SessionManager(list(ports),digest(BOOTSTRAP),adapter=adapter,worker_pool=pool,clock=lambda:self.now[0],idle_seconds=900)
        host=manager.create(BOOTSTRAP,'Room','Host')
        token=host['member_token']
        manager.forward(token,'POST','/chiave',io.BytesIO(b'host-key'),8)
        manager.enroll(token,'alice','Alice',[1]*100+[0]*412)
        return manager,pool,host,token
    def test_idle_device_gives_back_its_worker_and_reuploads_the_same_key(self):
        manager,pool,host,token=self._idle_manager()
        member=manager.rooms[host['room_id']].members[host['member_id']]
        first=member.port
        self.now[0]+=600; manager.state(token)            # a poll is presence
        self.now[0]+=600; manager.expire()
        self.assertEqual(pool.released,[])
        self.now[0]+=300; manager.expire()                # 900 s without any request
        self.assertEqual(pool.released,[first])
        self.assertIsNone(member.port)
        self.assertEqual(member.key_hash,hashlib.sha256(b'host-key').hexdigest())
        room=manager.rooms[host['room_id']]
        self.assertEqual(room.events[-1]['kind'],'idle_released')
        summary=manager.state(token)
        self.assertTrue(summary['members'][0]['paused'])
        self.assertFalse(summary['ready'])
        self.assertFalse(room.closed)
        # Back: a fresh empty worker, the same key only.
        self.error(409,manager.forward,token,'POST','/varco',b'query')
        self.error(409,manager.forward,token,'POST','/chiave',io.BytesIO(b'other-key'),9)
        manager.forward(token,'POST','/chiave',io.BytesIO(b'host-key'),8)
        self.assertIsNotNone(member.port)
        self.assertFalse(manager.state(token)['members'][0]['paused'])
        self.assertEqual(manager.forward(token,'POST','/varco',b'query').status,200)
    def test_idle_release_frees_a_slot_for_a_new_session(self):
        manager,pool,host,token=self._idle_manager(ports=(19040,))
        with self.assertRaises(SessionError):
            manager.create(BOOTSTRAP,'Second','Phone')
        self.now[0]+=900
        second=manager.create(BOOTSTRAP,'Second','Phone')
        self.assertEqual(manager.rooms[second['room_id']].members[second['member_id']].port,19040)
    def test_a_device_uploading_its_key_is_not_released(self):
        manager,pool,host,token=self._idle_manager()
        member=manager.rooms[host['room_id']].members[host['member_id']]
        manager._uploading.add(member.member_id)
        self.now[0]+=3600; manager.expire()
        self.assertEqual(pool.released,[])
        manager._uploading.discard(member.member_id)
        manager.expire()
        self.assertEqual(pool.released,[19030])
    def test_preallocated_evaluators_are_never_reclaimed_for_idleness(self):
        self.key(self.token,b'host-key')
        member=self.manager.rooms[self.host['room_id']].members[self.host['member_id']]
        port=member.port
        self.now[0]+=3600; self.manager.expire()
        self.assertEqual(member.port,port)
    def test_pinned_key_rejected_before_restarted_native_worker_can_be_poisoned(self):
        self.key(self.token,b'original-key')
        member=self.manager.rooms[self.host['room_id']].members[self.host['member_id']]
        state=self.adapter.states[member.port]
        state.update(chiave=False,chiave_sha256=None)
        self.error(409,self.key,self.token,b'different-key')
        self.assertFalse(state['chiave'])
        self.key(self.token,b'original-key')
        self.assertEqual(state['chiave_sha256'],hashlib.sha256(b'original-key').hexdigest())
    def test_slow_key_upload_does_not_hold_the_lock_and_is_admitted_again(self):
        guest=self.member()
        entered,release=threading.Event(),threading.Event()
        class Slow(io.BytesIO):
            def read(self,size=-1):
                entered.set();release.wait(5)
                return super().read(size)
        results=[]
        def upload(token,value):
            try: results.append(self.manager.forward(token,'POST','/chiave',Slow(value),len(value)).status)
            except SessionError as error: results.append(error.status)
        thread=threading.Thread(target=upload,args=(self.token,b'host-key'))
        thread.start()
        try:
            self.assertTrue(entered.wait(1))
            acquired=self.manager.lock.acquire(timeout=1)
            self.assertTrue(acquired,'a key still arriving must not hold the session lock')
            self.manager.lock.release()
            self.assertEqual(self.manager.state(self.token)['member_id'],self.host['member_id'])
            # One spool per member: a second upload of the same member is refused while the first runs.
            self.error(409,self.key,self.token,b'host-key')
        finally:
            release.set();thread.join(3)
        self.assertEqual(results,[200])
        # A member removed while its key was arriving is not provisioned.
        entered.clear();release.clear()
        thread=threading.Thread(target=upload,args=(guest['member_token'],b'guest-key'))
        thread.start()
        try:
            self.assertTrue(entered.wait(1))
            self.manager.revoke(self.token,guest["member_id"])
        finally:
            release.set();thread.join(3)
        self.assertNotEqual(results[-1],200)
    def test_pending_member_cannot_read_existing_roster(self):
        self.key(self.token,b'key');self.enroll()
        invite=self.manager.invite(self.token)['invite']
        guest=self.manager.join(invite,'Guest')
        state=self.manager.state(guest['member_token'])
        self.assertEqual(state['gallery'],[])
        self.assertEqual(state['events'],[])
        self.assertEqual(len(state['members']),1)

    def test_closed_room_history_is_bounded_and_short_lived(self):
        class Pool:
            def allocate(self):return 19020
            def release(self,port):pass
        manager=SessionManager([19020],digest(BOOTSTRAP),adapter=Adapter([19020]),worker_pool=Pool(),clock=lambda:self.now[0])
        last=None
        for _ in range(300):
            last=manager.create(BOOTSTRAP,'Room','Host')
            manager.close(last['member_token'])
        self.assertLessEqual(len(manager.rooms),128)
        self.assertTrue(manager.demo(last['demo_token'])['closed'])
        self.now[0]+=601
        manager.expire()
        self.assertEqual(manager.rooms,{})
        self.error(401,manager.demo,last['demo_token'])
    def test_public_creation_is_opt_in_globally_rate_limited_and_recovers(self):
        self.error(401,self.manager.create,'','Room','Host')
        class Pool:
            def allocate(self):return 19020
            def release(self,port):pass
        manager=SessionManager([19020],digest(BOOTSTRAP),adapter=Adapter([19020]),worker_pool=Pool(),clock=lambda:self.now[0],allow_public_creation=True,public_create_limit=2)
        self.assertTrue(manager.capabilities()['public_creation'])
        for _ in range(2):
            host=manager.create('','Room','Host');manager.close(host['member_token'])
        self.error(429,manager.create,'','Room','Host')
        self.error(401,manager.create,'wrong-token','Room','Host')
        self.now[0]+=61
        self.assertEqual(manager.create('','Room','Host')['role'],'host')
    def test_public_creation_rate_survives_gateway_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'state.json'
            adapter=Adapter(self.ports)
            kwargs=dict(adapter=adapter,state_path=path,clock=lambda:self.now[0],allow_public_creation=True,public_create_limit=1)
            manager=SessionManager(self.ports,digest(BOOTSTRAP),**kwargs)
            host=manager.create('','Room','Host');manager.close(host['member_token'])
            restored=SessionManager(self.ports,digest(BOOTSTRAP),**kwargs)
            self.error(429,restored.create,'','Room','Host')
    def test_trusted_preset_and_real_enrollment_keep_distinct_calibrated_thresholds(self):
        presets=validate_presets([{'schema':'varco-gallery-preset','version':1,'id':'synthetic-test','name':'Synthetic fixture','description':'Public test vectors','threshold':4,'entries':[{'identity_id':'synthetic-1','name':'Synthetic','vector':[1]*100+[0]*412}]}])
        manager=SessionManager(self.ports,digest(BOOTSTRAP),adapter=self.adapter,presets=presets)
        capabilities=manager.capabilities()
        self.assertEqual(capabilities['presets'][0]['count'],1)
        self.assertNotIn('entries',capabilities['presets'][0]);self.assertNotIn('vector',capabilities['presets'][0])
        host=manager.create(BOOTSTRAP,'Room','Host','synthetic-test')
        self.assertFalse(host['session']['ready'])
        self.assertEqual(host['session']['gallery_version'],1)
        self.assertEqual(manager.forward(host['member_token'],'POST','/chiave',b'key').status,200)
        manager.enroll(host['member_token'],'real-1','Real',[1]*100+[0]*412)
        member=manager.rooms[host['room_id']].members[host['member_id']]
        self.assertEqual([(entry[0],entry[1]) for entry in self.adapter.enrollments[member.port]],[('Synthetic',4),('Real',273)])
        self.assertEqual(len(presets['synthetic-test']['entries']),1)
        self.error(400,manager.create,BOOTSTRAP,'Room','Host','not-in-catalog')
    def test_preset_rejected_by_native_never_becomes_query_ready(self):
        presets=validate_presets([{'schema':'varco-gallery-preset','version':1,'id':'test','name':'Test','entries':[{'identity_id':'a','name':'A','vector':[1]*512}]}])
        manager=SessionManager(self.ports,digest(BOOTSTRAP),adapter=self.adapter,presets=presets)
        host=manager.create(BOOTSTRAP,'Room','Host','test')
        member=manager.rooms[host['room_id']].members[host['member_id']]
        self.adapter.fail_enroll.add(member.port)
        self.error(422,manager.forward,host['member_token'],'POST','/chiave',b'key')
        self.assertFalse(manager.state(host['member_token'])['ready'])
        self.error(422,manager.forward,host['member_token'],'POST','/varco',b'query')
        self.assertEqual(self.adapter.queries,[])
    def test_real_local_preset_catalog_loads_without_fabrication(self):
        paths=[Path(__file__).resolve().parent/'presets'/f'digiface-{size}.json' for size in (12,32,64,128)]
        if not all(path.exists() for path in paths):
            self.skipTest('curated local preset files not installed')
        presets=load_presets([str(path) for path in paths])
        self.assertEqual([len(presets[f'digiface-{n}']['entries']) for n in (12,32,64,128)],[12,32,64,128])
        self.assertTrue(all(entry['threshold']==4 for preset in presets.values() for entry in preset['entries']))
        for preset in presets.values():
            self.assertEqual(len({entry['name'] for entry in preset['entries']}),len(preset['entries']))
    def test_128_preset_replication_and_own_129th_enrollment(self):
        path=Path(__file__).resolve().parent/'presets'/'digiface-128.json'
        presets=load_presets([str(path)])
        manager=SessionManager(self.ports,digest(BOOTSTRAP),adapter=self.adapter,presets=presets)
        host=manager.create(BOOTSTRAP,'Room128','Host','digiface-128')
        manager.forward(host['member_token'],'POST','/chiave',b'test-only-eval-key')
        member=manager.rooms[host['room_id']].members[host['member_id']]
        self.assertEqual(len(self.adapter.enrollments[member.port]),128)
        expected=[entry['name'] for entry in presets['digiface-128']['entries']]
        self.assertEqual([entry[0] for entry in self.adapter.enrollments[member.port]],expected)
        manager.enroll(host['member_token'],'own-129','Own face',[1]*100+[0]*412)
        self.assertEqual(len(self.adapter.enrollments[member.port]),129)
        self.assertEqual(self.adapter.enrollments[member.port][-1][0:2],('Own face',273))
        self.assertEqual(len(presets['digiface-128']['entries']),128)

    def test_public_catalog_has_real_120_vectors_and_matching_published_credits(self):
        import hashlib
        directory=Path(__file__).resolve().parent
        paths=[directory/'presets'/f'public-{size}.json' for size in (12,32,64,120)]
        presets=load_presets([str(path) for path in paths])
        self.assertEqual([len(presets[f'public-{size}']['entries']) for size in (12,32,64,120)],[12,32,64,120])
        entries=presets['public-120']['entries']
        self.assertEqual(len({tuple(e['vector']) for e in entries}),120)
        self.assertEqual(presets['public-12']['entries'],entries[:12])
        self.assertEqual(presets['public-120']['credits_path'],'/public-gallery-credits.html')
        for path in paths:
            value=json.loads(path.read_text())
            self.assertEqual(value['provenance']['credits_sha256'],hashlib.sha256((directory/'static'/'public-gallery-credits.html').read_bytes()).hexdigest())

    def test_catalog_credits_cannot_redirect_to_external_or_private_paths(self):
        base={'schema':'varco-gallery-preset','version':1,'id':'test','name':'Test','entries':[{'identity_id':'a','name':'A','vector':[1]*512}]}
        for path in ['https://evil.example','/private.json','/static/../private.json']:
            with self.assertRaises(ValueError):
                validate_presets([dict(base,provenance={'credits_path':path})])
        presets=validate_presets([dict(base,provenance={'credits_path':'/public-gallery-credits.html','credits_sha256':'a'*64})])
        manager=SessionManager(self.ports,digest(BOOTSTRAP),adapter=self.adapter,presets=presets)
        self.assertEqual(manager.capabilities()['presets'][0]['credits_path'],'/public-gallery-credits.html')

    def test_malformed_or_unavailable_presets_rejected_not_silently_empty(self):
        base={'schema':'varco-gallery-preset','version':1,'id':'test','name':'Test','entries':[{'identity_id':'a','name':'A','vector':[1]*512}]}
        for bad in [dict(base,threshold=123),dict(base,entries=[]),dict(base,entries=[base['entries'][0],base['entries'][0]])]:
            with self.assertRaises(ValueError):validate_presets([bad])
        self.assertEqual(self.manager.capabilities()['presets'],[])

    def test_rejected_owner_admission_restores_previous_snapshot(self):
        self.key(self.token,b'key');self.enroll()
        room=self.manager.rooms[self.host['room_id']];member=room.members[self.host['member_id']]
        self.adapter.fail_enroll.add(member.port)
        self.error(422,self.enroll,'bob','Bob')
        self.assertEqual([v['name'] for v in room.gallery],['Alice'])
        self.assertEqual(room.gallery_version,1)
        self.assertEqual(member.synced_version,-1)

if __name__=='__main__':unittest.main()
