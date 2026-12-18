"""Exercise both HTTP modes on loopback, including the native BBH1 decoder."""
import base64
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import broker as b
import test_hook as fixtures


def item(raw):
    return base64.b64encode(raw).decode('ascii')


def reply():
    return dict(schema='clam-analysis/1', engine='titanarum', status='ok',
                input_sha256=b.digest(fixtures.INPUT).hex(),
                detections=['js_indicator.executable_dropper'],
                buffers=[dict(name='text', data_b64=item(b'test')),
                         dict(name='script', data_b64=item(fixtures.SCRIPT))],
                files=[dict(kind='embedded', bytes=len(fixtures.CHILD),
                            sha256=b.digest(fixtures.CHILD).hex(), data_b64=item(fixtures.CHILD))])


class Endpoint(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.server.calls.append((self.path, self.headers, body))
        if self.path == '/slow':
            time.sleep(.15)
        if self.path == '/redirect':
            self.send_response(307)
            self.send_header('Location', '/scan')
            self.end_headers()
            return
        if self.path == '/v1/jobs':
            self.send_json({'job_id': 'job1'}, 202)
            return
        self.send_json(reply())

    def do_GET(self):
        self.server.calls.append((self.path, self.headers, None))
        if '?' in self.path:
            self.send_json(dict(job_id='job1', engine='titanarum', status='done'))
        elif self.path.endswith('/metadata'):
            self.send_json(fixtures.envelope())
        else:
            self.send_data(fixtures.CHILD if self.path.endswith('/file') else fixtures.SCRIPT, 200)

    def send_json(self, obj, status=200):
        self.send_data(json.dumps(obj).encode(), status)

    def send_data(self, data, status):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        try:
            if self.path == '/drip':
                for i in range(0, len(data), 20):
                    self.wfile.write(data[i:i+20])
                    time.sleep(.015)
            else:
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass


class API(fixtures.NativeClient, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Endpoint)
        cls.url = 'http://127.0.0.1:%d' % cls.server.server_port
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    def setUp(self):
        self.server.calls = []

    def test_native_to_http(self):
        for api in (b.DirectAPI(self.url+'/scan', 'fixture', total_ms=3000),
                    b.Blastbox(self.url, 'fixture', total_ms=3000)):
            rc = self.exchange(lambda sock: b.handle(sock, api, 'titanarum', fixtures.Rules()), 2000)
            self.assertEqual(rc, 0)
        self.assertGreater(int(self.server.calls[0][1]['X-Timeout-Ms']), 750)

    def test_native_timeout(self):
        api = b.DirectAPI(self.url+'/slow', 'fixture', total_ms=50)
        self.assertEqual(self.exchange(lambda sock: b.handle(sock, api, 'titanarum', fixtures.Rules())), 1)

    def test_direct(self):
        api = b.DirectAPI(self.url+'/scan', 'fixture', total_ms=3000)
        e, fetch = api.submit('titanarum', fixtures.INPUT, time.monotonic()+2)
        self.assertEqual(b.analyze('titanarum', fixtures.INPUT, e, fetch, fixtures.Rules(), 8, b.MAX),
                         ([3, 1], [(1, b'test'), (3, fixtures.SCRIPT)], [(16, fixtures.CHILD)]))
        [(path, headers, body)] = self.server.calls
        self.assertEqual((path, body), ('/scan', fixtures.INPUT))
        self.assertEqual(headers['Authorization'], 'Bearer fixture')
        self.assertEqual(headers['X-Input-SHA256'], b.digest(body).hex())
        self.assertGreater(int(headers['X-Timeout-Ms']), 750)

    def test_async(self):
        api = b.Blastbox(self.url, 'fixture', poll_ms=40)
        e, fetch = api.submit('titanarum', fixtures.INPUT, time.monotonic()+1)
        self.assertEqual(fetch('file', len(fixtures.CHILD)), fixtures.CHILD)
        self.assertEqual(e, fixtures.envelope())
        self.assertEqual([c[0] for c in self.server.calls],
                         ['/v1/jobs', '/v1/jobs/job1?wait=0.04', '/v1/jobs/job1/metadata',
                          '/v1/jobs/job1/artifacts/file'])

    def test_connect_timeout(self):
        api = b.DirectAPI(self.url+'/scan', 'test', connect_ms=45)
        with patch('socket.create_connection', side_effect=TimeoutError) as connect:
            self.assertRaises(TimeoutError, api.submit, 'titanarum', fixtures.INPUT, time.monotonic()+1)
            self.assertAlmostEqual(connect.call_args.args[1], .045)

    def test_no_redirect(self):
        api = b.DirectAPI(self.url+'/redirect', 'test')
        self.assertRaises(ValueError, api.submit, 'titanarum', fixtures.INPUT, time.monotonic()+1)
        self.assertEqual(len(self.server.calls), 1)

    def test_timeout_status(self):
        for path, read, total in [('/slow', 30, 500), ('/drip', 250, 65)]:
            api = b.DirectAPI(self.url+path, 'test', read_ms=read, total_ms=total)
            left, right = socket.socketpair()
            with left, right:
                prefix = b'BBH1' + bytes(16) + b.digest(fixtures.INPUT)
                left.sendall(b.REQUEST.pack(prefix, len(fixtures.INPUT), 0, 8, 5000, b.MAX) + fixtures.INPUT)
                left.shutdown(socket.SHUT_WR)
                b.handle(right, api, 'titanarum', fixtures.Rules())
                self.assertEqual(b.REPLY.unpack(b.read_exact(left, 60)), (prefix, 1, 0, 0, 0, 0))

    def test_contract(self):
        for key, value in [('detections', ['unmapped']), ('files', [dict(reply()['files'][0], sha256='0'*64)]),
                           ('buffers', [dict(name='ocr', data_b64='!')]), ('status','partial')]:
            bad = dict(reply(), **{key:value})
            self.assertRaises(ValueError, b.analyze, 'titanarum', fixtures.INPUT, bad, None, fixtures.Rules(), 8, b.MAX)

    def test_config(self):
        for url in ['http://example.com', 'https://user@example.com', 'https://example.com?key=1']:
            self.assertRaises(ValueError, b.DirectAPI, url, 'test')
        for ms in [0, -1, 60001]:
            self.assertRaises(ValueError, b.DirectAPI, self.url, 'test', read_ms=ms)
