"""Rule-driven dispatch tested against the native codec and a loopback HTTP API."""
import json
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import broker as b
import test_hook as fixtures
import test_api as api
from http.server import ThreadingHTTPServer
from threading import Thread

SOURCE = Path(__file__).with_name('enrich.json').read_text()
RID = 'phish:credential_language'


class FakeArgon:
    """Stand-in for the two-pass PyO3 contract, not a rule interpreter."""
    def scan_enriched_obj(self, doc, extra=None):
        reqs, hits = [], []
        if b'%PDF-' in doc['payload']:
            if extra is None:
                reqs = [SimpleNamespace(tool='titanarum', rule_id=RID, as_buffer='text',
                                        input_bytes=doc['payload'], input_path=None, contract='bytes')]
            elif extra['text'] == b'test':
                hits = [dict(rule_id=RID)]
        return SimpleNamespace(enrichments=reqs, detections=json.dumps(hits))


def plan():
    return b.RulePlan(SOURCE, 'titanarum', lambda _: FakeArgon())


class Triggers(fixtures.NativeClient, unittest.TestCase):
    def test_no_request_on_miss(self):
        backend = Mock()
        self.assertEqual(b.dispatch(backend, 'titanarum', plan(), b'not selected',
                                    time.monotonic()+1, 8, b.MAX, b.ARGON), ([], [], []))
        backend.submit.assert_not_called()

    def test_wrong_tool_conflict_unknown_and_empty(self):
        for action in (2, 3, 16, 128, 0):
            backend = Mock()
            self.assertRaises(ValueError, b.dispatch, backend, 'titanarum', plan(), fixtures.INPUT,
                              time.monotonic()+1, 8, b.MAX, action)
            backend.submit.assert_not_called()

    def test_untrusted_bindings(self):
        for field, value in [('tool','https://example.invalid'), ('input','self'), ('as','unknown'),
                             ('contract','json'), ('context',[])]:
            rules = json.loads(SOURCE)
            rules[0]['enrich'][field] = value
            self.assertRaises(ValueError, b.RulePlan, json.dumps(rules), 'titanarum', Mock())

    def test_no_alert_for_gate_or_joined_pages(self):
        rules = plan().select('titanarum', fixtures.INPUT, b.ARGON)
        e = fixtures.envelope()
        e.update(artifacts=[], warnings=[])
        e['payload']['children'] = [dict(type='extracted_text', text=t, char_count=len(t))
                                    for t in ['te', 'st']]
        hits, _, files = b.analyze('titanarum', fixtures.INPUT, e, Mock(), rules, 8, b.MAX)
        self.assertEqual((hits, files), ([], []))

    def test_native_to_loopback(self):
        with ThreadingHTTPServer(('127.0.0.1', 0), api.Endpoint) as server:
            server.calls = []
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                endpoint = b.DirectAPI(f'http://127.0.0.1:{server.server_port}/scan', 'test')
                for action in (b.ARGON, b.ARGON | 1 | b.PDF, 1):
                    rules = plan() if action & b.ARGON else b.RulePlan(
                        Path(__file__).with_name('rules.json').read_text(), 'titanarum', lambda _: fixtures.Rules())
                    result = self.exchange(lambda conn: b.handle(conn, endpoint, 'titanarum', rules),
                                           action=action)
                    self.assertEqual(result, 0)
                self.assertEqual(len(server.calls), 3)
                self.assertEqual([h['Content-Type'] for _, h, _ in server.calls],
                                 ['application/octet-stream','application/pdf','application/octet-stream'])
            finally:
                server.shutdown()

    def test_real_argon_if_installed(self):
        try:
            import argon_matrix
        except ImportError:
            self.skipTest('install argon_matrix to verify the real enrichment gate')
        rules = b.RulePlan(SOURCE, 'titanarum', argon_matrix.RuleSet)
        self.assertIsNone(rules.select('titanarum', b'plain', b.ARGON))
        resume = rules.select('titanarum', fixtures.INPUT, b.ARGON)
        self.assertEqual(json.loads(resume.scan_obj({'text': b'password'})), [])
        matches = json.loads(resume.scan_obj({'text': b'verify your account password'}))
        self.assertEqual(matches[0]['rule_id'], RID)


class LogicalParser(unittest.TestCase):
    def test_parser(self):
        matcher = (fixtures.LIB/'matcher.h').read_text()
        parser = (fixtures.LIB/'readdb.c').read_text()
        types = matcher[matcher.index('typedef enum tdb_type'):matcher.index('// clang-format on', matcher.index('struct cli_lsig_tdb {'))]
        actual = parser[parser.index('struct lsig_attrib {'):parser.index('#define FREE_TDB(')]
        stubs = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <assert.h>
#include <string.h>
#define HAVE_ANALYSIS_HOOK 1
#define cli_errmsg(...) ((void)0)
#define cli_dbgmsg(...) ((void)0)
#define MPOOL_REALLOC2(pool,p,size) realloc(p,size)
#define cli_ftcode(s) 0
#define CL_TYPE_ERROR 1
#define cli_isnumber(s) (strspn(s,"0123456789")==strlen(s))
static unsigned cli_strtokenize(char *s, char delim, unsigned cap, const char **tokens) {
    unsigned n=0;
    while(s && n<cap) {
        tokens[n++]=s;
        s=strchr(s,delim);
        if(s) *s++=0;
    }
    return n;
}
"""
        main = r"""
static void check(const char *str, int rc, unsigned mask) {
    char buf[512];
    strcpy(buf,str);
    struct cli_lsig_tdb t={0};
    assert(lsigattribs(buf,&t)==rc);
    if(!rc) {
        assert(t.external==mask && t.target && !t.target[0]);
        if(mask) assert(t.engine[0]==51 && t.engine[1]==255);
    }
    free(t.val); free(t.range); free(t.str);
}
int main(void) {
    check("Target:0",0,0);
    check("Engine:51-255,Target:0,External:titanarum",0,AH_TITAN);
    check("Engine:51-255,External:redtusk,Target:0",0,AH_REDTUSK);
    check("Engine:51-255,Target:0,External:williamtells",0,AH_WILLIAM);
    check("Engine:51-255,External:argon,FileSize:1-500,Target:0",0,AH_ARGON);
    check("Target:0,External:argon",-1,0);
    check("Engine:51-255,Target:0,External:argon,External:argon",-1,0);
    check("Engine:51-255,Target:0,External:clamav",-1,0);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp)/'parser'
            subprocess.run(['cc','-std=c11','-I',str(fixtures.LIB),'-x','c','-','-o',str(binary)],
                           input=stubs+types+actual+main,text=True,check=True)
            subprocess.run([binary],check=True)
