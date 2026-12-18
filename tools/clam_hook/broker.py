"""Local BBH1 PDF broker. Requires Linux and Argon Matrix's Python binding."""
import argparse
import hashlib
import http.client
import json
import os
import re
import secrets
import signal
import socket
import struct
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

MAX = 8 << 20
ENGINES = ('titanarum', 'redtusk', 'williamtells')
BUFFERS = {'text': 1, 'qr': 2, 'script': 3, 'ocr': 4}
RULES = {'phish:credential_language': 1, 'phish:qr_link': 2}
REQUEST = struct.Struct('!52sIBBHI')
REPLY = struct.Struct('!52sBBBBI')
ITEM = struct.Struct('!BI32s')


def require(ok):
    if not ok:
        raise ValueError('invalid hook contract')


def digest(data):
    return hashlib.sha256(data).digest()


def unique(items):
    result = {}
    for k, v in items:
        require(k not in result)
        result[k] = v
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


class Blastbox:
    def __init__(self, endpoint, token):
        url = urlsplit(endpoint)
        require(url.hostname and not url.username and not url.password and
                not url.query and not url.fragment and url.path in ('', '/'))
        require(url.scheme == 'https' or
                (url.scheme == 'http' and url.hostname in ('127.0.0.1', '::1')))
        self.url = url
        self.token = token

    def call(self, path, end, cap=1 << 20, body=None, content_type=None):
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        cls = http.client.HTTPSConnection if self.url.scheme == 'https' else http.client.HTTPConnection
        conn = cls(self.url.hostname, self.url.port, timeout=left)
        headers = {'Authorization': 'Bearer ' + self.token}
        if content_type:
            headers['Content-Type'] = content_type
        try:
            conn.request('POST' if body is not None else 'GET', '/v1/jobs' + path, body, headers)
            response = conn.getresponse()
            require(response.status == (202 if body is not None else 200))
            data = response.read(cap + 1)
            require(len(data) <= cap)
            return data
        finally:
            conn.close()

    def submit(self, engine, data, end):
        require(engine in ENGINES)
        boundary = secrets.token_hex(24)
        fields = [('engine', engine), ('net_policy', 'none')]
        form = ''.join(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'
                       for key, value in fields)
        form += (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="layer.pdf"\r\n'
                 'Content-Type: application/pdf\r\n\r\n')
        body = form.encode() + data + f'\r\n--{boundary}--\r\n'.encode()
        job = parse(self.call('', end, body=body, content_type='multipart/form-data; boundary=' + boundary))
        jid = job['job_id']
        require(re.fullmatch('[A-Za-z0-9_-]{1,128}', jid))
        path = '/' + jid
        while True:
            state = parse(self.call(path + '?wait=0.25', end))
            require(state['job_id'] == jid and state['engine'] == engine)
            require(state.get('net_policy') in (None, 'none'))
            if state['status'] == 'done':
                break
            require(state['status'] in ('queued', 'running'))
            time.sleep(.01)
        envelope = parse(self.call(path + '/metadata', end))
        return envelope, lambda key, cap: self.call(path + '/artifacts/' + key, end, cap)


def node_type(node):
    return node.get('_type', node.get('type'))


def analyze(engine, data, envelope, fetch, rules, max_files, budget):
    """Map host-validated output. Only the selected engine can supply each signal."""
    hexdigest = digest(data).hex()
    require(engine in ENGINES and envelope['engine'] == engine and envelope['status'] == 'ok'
            and envelope['input_sha256'] == hexdigest)
    require(isinstance(envelope['artifacts'], list) and isinstance(envelope['warnings'], list))
    require(0 <= max_files <= 8 and 0 <= budget <= MAX)
    hits, buffers, files = [], {}, []
    used = 0

    def hit(code):
        if code not in hits:
            hits.append(code)

    def add(name, raw):
        nonlocal used
        if not raw:
            return
        before = buffers.get(name, b'')
        part = (b'\n' if before else b'') + raw
        require(len(before) + len(part) <= 262144 and used + len(part) <= budget)
        used += len(part)
        buffers[name] = before + part
        # Match one logical value at a time, never across page or barcode boundaries.
        detections = parse(rules.scan_obj({name: raw}))
        require(isinstance(detections, list))
        for detection in detections:
            hit(RULES[detection['rule_id']])

    root = envelope['payload']
    warnings = envelope['warnings']
    for warning in warnings:
        code = warning['code']
        require(engine == 'titanarum')
        require(code.startswith(('js_indicator.', 'action.', 'metadata_spoof.',
                'stream_anomaly.', 'structural.')) or
                code in ('launch_action', 'embedded_mismatch',
                                                    'hidden_layer', 'url_flag', 'form_field'))
        require('exceeded' not in code and 'truncated' not in code)
        if code == 'js_indicator.executable_dropper':
            hit(3)
    if engine == 'williamtells':
        require(node_type(root) == 'record')
        fields = root['fields']
        require(fields['schema'] == 'wtqrk.scan/1' and
                all(fields[k] is False for k in ('budget_exhausted', 'detections_truncated', 'payloads_truncated')))
        require(isinstance(fields['payloads'], list) and len(fields['payloads']) <= 256)
        require(type(fields['detection_count']) is int and fields['detection_count'] >= 0)
        require(bool(fields['payloads']) == (fields['detection_count'] > 0))
        for value in fields['payloads']:
            require(isinstance(value, str) and len(value) <= 4096)
            add('qr', value.encode())
    else:
        require(node_type(root) == 'embedded_resource')
        meta = root['metadata']['fields']
        if engine == 'titanarum':
            require(meta['schema_version'] == '1' and meta['document_sha256'] == hexdigest)
        else:
            require(not meta.get('redtusk:truncated') and 'redtusk_rmeta' in meta)
        todo = [root]
        while todo:
            node = todo.pop()
            kind = node_type(node)
            require(kind in ('extracted_text', 'page', 'embedded_resource', 'record'))
            if engine == 'redtusk' and kind == 'embedded_resource':
                fields = (node.get('metadata') or {}).get('fields', {})
                if 'redtusk:ocr' in fields:
                    ocr = fields['redtusk:ocr']['fields']
                    require(ocr['text_truncated'] is False and not ocr.get('skipped'))
                    add('ocr', ocr['text'].encode())
            if kind == 'extracted_text':
                text = node['text']
                require(isinstance(text, str) and node['char_count'] == len(text))
                add('text', text.encode())
            if kind in ('page', 'embedded_resource'):
                require(isinstance(node['children'], list))
                todo.extend(reversed(node['children']))

    ids = set()
    for item in envelope['artifacts']:
        kind = item['kind']
        if kind not in ('embedded_file', 'script'):
            continue
        require(engine != 'williamtells' and (kind != 'script' or engine == 'titanarum'))
        key, size = item['id'], item['bytes']
        require(re.fullmatch(r'[A-Za-z0-9._-]{1,128}', key) and key not in ('.', '..') and key not in ids)
        ids.add(key)
        require(type(size) is int and 0 < size <= budget - used)
        if kind == 'embedded_file':
            require(len(files) < max_files and size > 5)
        else:
            require(size <= 262144)
        raw = fetch(key, size)
        require(len(raw) == size and digest(raw).hex() == item['sha256'])
        if kind == 'script':
            add('script', raw)
        else:
            require(item['sha256'] != hexdigest)
            files.append((16, raw))
            used += size
    return hits, [(BUFFERS[k], v) for k, v in buffers.items()], files


def encode(prefix, hits, buffers, files):
    entries = buffers + files
    return (REPLY.pack(prefix, 0, len(hits), len(buffers), len(files), sum(len(v) for _, v in entries))
            + bytes(hits) + b''.join(ITEM.pack(k, len(v), digest(v)) + v for k, v in entries))


def read_exact(conn, n):
    result = bytearray()
    while len(result) < n:
        part = conn.recv(n - len(result))
        require(part)
        result.extend(part)
    return bytes(result)


def handle(conn, backend, engine, rules):
    start = time.monotonic()
    conn.settimeout(.75)
    prefix, size, depth, count, ms, budget = REQUEST.unpack(read_exact(conn, REQUEST.size))
    require(prefix[:4] == b'BBH1' and 0 < size <= MAX and count <= 8 and budget <= MAX and 0 < ms <= 750)
    end = start + ms / 1000
    try:
        data = read_exact(conn, size)
        require(not conn.recv(1) and digest(data) == prefix[20:])
        envelope, fetch = backend.submit(engine, data, end)
        packet = encode(prefix, *analyze(engine, data, envelope, fetch, rules, count, budget))
        if time.monotonic() >= end:
            raise TimeoutError()
    except Exception as exc:
        # Never log exception text, worker output, job tokens or document content.
        print(f'analysis hook {engine} failed ({type(exc).__name__})', file=sys.stderr, flush=True)
        packet = REPLY.pack(prefix, 1 if isinstance(exc, TimeoutError) else 2, 0, 0, 0, 0)
    conn.sendall(packet)


def serve(path, backend, engine, rules):
    # Single-threaded parent, isolated per-request process. No persistent worker
    # holds a client socket open after its request exits.
    require(os.path.isabs(path))
    os.umask(0o077)
    children = set()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path)
        listener.listen(4)
        listener.settimeout(.1)
        try:
            while True:
                for pid in children.copy():
                    if os.waitpid(pid, os.WNOHANG)[0]:
                        children.remove(pid)
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                with conn:
                    _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid != os.geteuid() or len(children) >= 4:
                        continue
                    pid = os.fork()
                    if pid:
                        children.add(pid)
                        continue
                    try:
                        listener.close()
                        signal.signal(signal.SIGALRM, signal.SIG_DFL)
                        signal.setitimer(signal.ITIMER_REAL, .8)
                        handle(conn, backend, engine, rules)
                    finally:
                        os._exit(0)
        finally:
            os.unlink(path)


if __name__ == '__main__':
    import argon_matrix
    parser = argparse.ArgumentParser()
    parser.add_argument('--socket', required=True)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--engine', required=True, choices=ENGINES)
    parser.add_argument('--rules', type=Path, required=True)
    args = parser.parse_args()
    token = os.environ['BLASTBOX_API_KEY']
    require(token and token.strip() == token)
    source = args.rules.read_text()
    definitions = parse(source)
    require(isinstance(definitions, list) and definitions)
    ids = [r['id'] for r in definitions]
    require(len(ids) == len(set(ids)) and set(ids) <= RULES.keys())
    serve(args.socket, Blastbox(args.endpoint, token), args.engine, argon_matrix.RuleSet(source))
