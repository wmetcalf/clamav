"""Cross-language contract tests using real stream sockets and the C decoder."""
import ctypes as C
import json
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import broker as b

INPUT = b'%PDF-1.7\n% harmless contract fixture\n%%EOF'
CHILD = b'harmless child'
SCRIPT = b'/* harmless */'
LIB = Path(__file__).resolve().parents[2] / 'libclamav'


def artifact(key, kind, data):
    return dict(id=key, kind=kind, bytes=len(data), sha256=b.digest(data).hex())


def envelope(engine='titanarum'):
    sha = b.digest(INPUT).hex()
    root = dict(_type='embedded_resource', metadata=dict(fields=dict(schema_version='1', document_sha256=sha)),
                children=[dict(_type='extracted_text', text='test', char_count=4)])
    return dict(engine=engine, input_sha256=sha, status='ok', payload=root,
                warnings=[dict(code='js_indicator.executable_dropper')],
                artifacts=[artifact('file', 'embedded_file', CHILD), artifact('js', 'script', SCRIPT)])


class Rules:
    def scan_obj(self, obj):
        if 'qr' in obj:
            return '[{"rule_id":"phish:qr_link"}]'
        return '[{"rule_id":"phish:credential_language"}]' if 'text' in obj else '[]'


class Fake:
    total = .75
    def submit(self, engine, data, end):
        b.require(data == INPUT)
        return envelope(), lambda key, cap: {'file': CHILD, 'js': SCRIPT}[key]


class Mapping(unittest.TestCase):
    def analyze(self, e):
        return b.analyze(e['engine'], INPUT, e, Fake().submit('', INPUT, 0)[1], Rules(), 8, b.MAX)

    def test_titan(self):
        self.assertEqual(self.analyze(envelope()), ([3, 1], [(1, b'test'), (3, SCRIPT)], [(16, CHILD)]))

    def test_redtusk(self):
        e = envelope('redtusk')
        e.update(warnings=[], artifacts=e['artifacts'][:1])
        fields = {'redtusk_rmeta': '{}', 'redtusk:ocr': dict(fields=dict(text='ocr', text_truncated=False))}
        e['payload']['metadata']['fields'] = fields
        self.assertEqual(self.analyze(e)[1], [(4, b'ocr'), (1, b'test')])
        fields['redtusk:ocr']['fields']['text_truncated'] = True
        self.assertRaises(ValueError, self.analyze, e)

    def test_william(self):
        e = envelope('williamtells')
        fields = dict(schema='wtqrk.scan/1', budget_exhausted=False, detections_truncated=False,
                      payloads_truncated=False, detection_count=1, payloads=['qr'])
        e.update(warnings=[], artifacts=[], payload=dict(type='record', fields=fields))
        self.assertEqual(self.analyze(e), ([2], [(2, b'qr')], []))
        fields['budget_exhausted'] = True
        self.assertRaises(ValueError, self.analyze, e)

    def test_invalid(self):
        for k, v in [('input_sha256', '0'*64), ('warnings', [{'code':'timed_out'}]),
                     ('status','engine_error'), ('engine','clamav')]:
            with self.subTest(k=k):
                self.assertRaises(ValueError, self.analyze, dict(envelope(), **{k:v}))
        for k, v in [('id','../file'), ('bytes',2), ('sha256','a'*64)]:
            e = envelope()
            e['artifacts'][0][k] = v
            self.assertRaises(ValueError, self.analyze, e)

    def test_ingress(self):
        api = b.Blastbox('http://127.0.0.1:8000', 'fixture')
        with patch.object(api, 'call', side_effect=[b'{"job_id":"a"}', b'{"status":"done","job_id":"a","engine":"titanarum"}',
                                                   json.dumps(envelope()), CHILD]) as call:
            e, fetch = api.submit('titanarum', INPUT, time.monotonic()+1)
            self.assertEqual(e, envelope())
            self.assertEqual(fetch('file', len(CHILD)), CHILD)
            self.assertEqual([args.args[0] for args in call.call_args_list],
                             ['', '/a?wait=0.25', '/a/metadata', '/a/artifacts/file'])
            self.assertIn(INPUT, call.call_args_list[0].kwargs['body'])

    def test_wrong_job_or_network(self):
        api = b.Blastbox('http://127.0.0.1:8000', 'fixture')
        for key, value in [('job_id', 'other'), ('engine', 'clamav'), ('net_policy', 'live')]:
            state = dict(job_id='a', engine='titanarum', status='done')
            state[key] = value
            with patch.object(api, 'call', side_effect=[b'{"job_id":"a"}', json.dumps(state)]) as call:
                self.assertRaises(ValueError, api.submit, 'titanarum', INPUT, time.monotonic()+1)
                self.assertEqual(call.call_count, 2)

    def test_missing_child_list_and_output_caps(self):
        e = envelope()
        del e['payload']['children']
        self.assertRaises(KeyError, self.analyze, e)
        for files, size in [(0, b.MAX), (8, 5)]:
            self.assertRaises(ValueError, b.analyze, 'titanarum', INPUT, envelope(),
                              Fake().submit('', INPUT, 0)[1], Rules(), files, size)

    def test_split_pages_and_duplicate_alerts(self):
        e = envelope()
        e['payload']['children'] *= 2
        hits, buffers, _ = self.analyze(e)
        self.assertEqual(hits, [3, 1])
        self.assertEqual(buffers[0], (1, b'test\ntest'))

    def test_real_rules_if_installed(self):
        try:
            import argon_matrix
        except ImportError:
            self.skipTest('install argon_matrix to run the binding test')
        rules = argon_matrix.RuleSet(Path(__file__).with_name('rules.json').read_text())
        hits = json.loads(rules.scan_obj({'text': b'Verify your account with password'}))
        self.assertEqual(hits[0]['rule_id'], 'phish:credential_language')


class NativeClient:
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        wrapper = Path(tmp.name)/'wrapper.c'
        wrapper.write_text('''
#include <stdlib.h>
#include <string.h>
#include "analysis_hook.h"
int run(int fd, const unsigned char *data, unsigned len, int timeout, int action) {
    struct ah_result out;
    int rc = ah_exchange(fd, action, data, len, 0, 8, AH_MAX_BYTES, ah_now()+timeout, &out);
    if (!rc && (out.nhits != 2 || out.hits[0] != 3 || out.hits[1] != 1 ||
        out.nbuffers != 2 || out.buffers[0].kind != 1 || out.buffers[1].kind != 3 ||
        out.buffers[0].length != 4 || memcmp(out.buffers[0].data, "test", 4) ||
        out.nfiles != 1 || out.files[0].length != 14 || memcmp(out.files[0].data, "harmless child", 14)))
        rc = 99;
    free(out.storage);
    return rc;
}
''')
        so = Path(tmp.name)/'wire.so'
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-I',str(LIB),
                        str(wrapper),str(LIB/'analysis_hook.c'),'-lcrypto','-o',str(so)],check=True)
        cls.lib = C.CDLL(str(so))
        cls.lib.run.argtypes = (C.c_int, C.c_char_p, C.c_uint, C.c_int, C.c_int)

    def exchange(self, serve, ms=500, action=0):
        left, right = socket.socketpair()
        with left:
            errors = []
            def worker():
                with right:
                    try:
                        serve(right)
                    except Exception as exc:
                        errors.append(exc)
            thread = threading.Thread(target=worker)
            thread.start()
            rc = self.lib.run(left.fileno(), INPUT, len(INPUT), ms, action)
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            return rc


class Wire(NativeClient, unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(self.exchange(lambda sock:b.handle(sock, Fake(), 'titanarum', Rules())), 0)

    def test_deadline(self):
        self.assertEqual(self.exchange(lambda sock:time.sleep(.08), 20), 1)

    def test_corrupt(self):
        def peer(sock):
            header = b.read_exact(sock, 64)
            b.read_exact(sock, len(INPUT))
            packet = b.encode(header[:52], [3,1], [(1,b'test'),(3,SCRIPT)], [(16,CHILD)])
            sock.sendall(mutate(packet))
        for mutate in (lambda p:p[:-1], lambda p:p+b'x', lambda p:b'X'+p[1:],
                       lambda p:p[:-1]+b'!', lambda p:p[:60]+b'\xff'+p[61:],
                       lambda p:p[:55]+b'\xff'+p[56:]):
            self.assertIn(self.exchange(peer), (2,3))
