"""Worker ownership tests with fake child handles; no processes or sockets."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from worker_pool import ManagedWorkerPool, PoolUnavailable


class Child:
    stdout = None
    def __init__(self): self.alive = True; self.signals = []
    def poll(self): return None if self.alive else 0
    def terminate(self): self.signals.append('terminate'); self.alive = False
    def kill(self): self.signals.append('kill'); self.alive = False
    def wait(self, timeout=None): return 0


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        # Existing Python binary is used only as a validated path, never executed.
        import sys
        self.pool = ManagedWorkerPool(Path(sys.executable), [19670,19671], run_dir=Path(self.tmp.name))
        self.free = patch.object(self.pool, '_port_free', return_value=True).start()
        self.ready = patch.object(self.pool, '_await_ready').start()
        self.spawn = patch('worker_pool.subprocess.Popen', side_effect=lambda *a, **k: Child()).start()
        self.addCleanup(patch.stopall)
        self.addCleanup(self.tmp.cleanup)

    def test_distinct_owners_and_capacity(self):
        a = self.pool.allocate(); b = self.pool.allocate()
        self.assertNotEqual(a,b)
        with self.assertRaises(PoolUnavailable): self.pool.allocate()
        self.assertEqual(self.spawn.call_count,2)

    def test_release_never_signals_unowned_port(self):
        self.pool.release(19670)
        self.spawn.assert_not_called()
        port = self.pool.allocate(); child = self.pool._workers[port]
        self.pool.release(9999)
        self.assertEqual(child.signals,[])
        self.pool.release(port)
        self.assertEqual(child.signals,['terminate'])
        self.pool.release(port)
        self.assertEqual(child.signals,['terminate'])

    def test_occupied_ports_are_never_adopted(self):
        self.free.return_value = False
        with self.assertRaises(PoolUnavailable): self.pool.allocate()
        self.spawn.assert_not_called()

    def test_failed_start_cleans_only_new_child(self):
        children=[]
        self.spawn.side_effect=lambda *a, **k: children.append(Child()) or children[-1]
        self.ready.side_effect=PoolUnavailable('startup failed')
        with self.assertRaises(PoolUnavailable): self.pool.allocate()
        self.assertEqual(children[0].signals,['terminate'])
        self.assertEqual(self.pool._workers,{})

    def test_closed_pool_refuses_new_processes(self):
        self.pool.allocate(); self.pool.close()
        with self.assertRaises(PoolUnavailable): self.pool.allocate()
        self.assertEqual(len(self.pool._workers),0)

    def test_server_controls_entire_command(self):
        self.pool.allocate()
        argv=self.spawn.call_args.args[0]
        self.assertEqual(argv[1:],['serve','19670','512','273'])
        self.assertEqual(self.spawn.call_args.kwargs['env']['RAYON_NUM_THREADS'],'16')

if __name__ == '__main__': unittest.main()
