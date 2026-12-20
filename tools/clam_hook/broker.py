"""Local BBH1/BBH2 analysis broker. Requires Linux and Argon Matrix's Python binding."""
import argparse
import base64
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


def remaining(end):
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    return left


class HTTP:
    def __init__(self, endpoint, token, *, connect_ms=750, read_ms=750, total_ms=750):
        require(all(type(v) is int and 1 <= v <= 60000 for v in (connect_ms, read_ms, total_ms)))
        require(token and all(33 <= ord(c) <= 126 for c in token))
        url = urlsplit(endpoint)
        require(url.hostname and url.username is None and url.password is None and
                not url.query and not url.fragment and url.port != 0)
        require(url.scheme == 'https' or
                (url.scheme == 'http' and url.hostname in ('127.0.0.1', '::1')))
        self.url = url
        self.token = token
        self.connect = connect_ms / 1000
        self.read = read_ms / 1000
        self.total = total_ms / 1000

    def request(self, path, end, cap, body, content_type, expected, extra=None):
        cls = http.client.HTTPSConnection if self.url.scheme == 'https' else http.client.HTTPConnection
        conn = cls(self.url.hostname, self.url.port, timeout=min(self.connect, remaining(end)))
        response = None
        headers = {'Authorization': 'Bearer ' + self.token, **(extra or {})}
        if content_type:
            headers['Content-Type'] = content_type
        try:
            conn.connect()
            sock = conn.sock
            sock.settimeout(remaining(end))
            conn.request('POST' if body is not None else 'GET', path, body, headers)
            sock.settimeout(min(self.read, remaining(end)))
            response = conn.getresponse()
            require(response.status == expected)
            require(response.length is None or response.length <= cap)
            if response.status == 200 and content_type in ('application/pdf', 'application/octet-stream'):
                require(response.headers.get_content_type() == 'application/json')
            data = bytearray()
            while not response.isclosed():
                sock.settimeout(min(self.read, remaining(end)))
                part = response.read1(min(65536, cap + 1 - len(data)))
                if not part:
                    break
                data.extend(part)
                require(len(data) <= cap)
            require(response.length in (None, 0))
            remaining(end)
            return bytes(data)
        finally:
            if response is not None:
                response.close()
            conn.close()


class Blastbox(HTTP):
    def __init__(self, *args, poll_ms=250, **kwargs):
        super().__init__(*args, **kwargs)
        require(self.url.path in ('', '/') and type(poll_ms) is int and 0 <= poll_ms <= 60000)
        self.poll = poll_ms / 1000

    def call(self, path, end, cap=1 << 20, body=None, content_type=None):
        return self.request('/v1/jobs' + path, end, cap, body, content_type, 202 if body is not None else 200)

    def submit(self, engine, data, end, *, pdf=True):
        require(engine in ENGINES)
        boundary = secrets.token_hex(24)
        fields = [('engine', engine), ('net_policy', 'none')]
        form = ''.join(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'
                       for key, value in fields)
        filename, mime = ('layer.pdf', 'application/pdf') if pdf else ('layer.bin', 'application/octet-stream')
        form += (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                 f'Content-Type: {mime}\r\n\r\n')
        body = form.encode() + data + f'\r\n--{boundary}--\r\n'.encode()
        job = parse(self.call('', end, body=body, content_type='multipart/form-data; boundary=' + boundary))
        jid = job['job_id']
        require(re.fullmatch('[A-Za-z0-9_-]{1,128}', jid))
        path = '/' + jid
        while True:
            wait = min(self.poll, self.read / 2, remaining(end) / 2)
            state = parse(self.call(path + f'?wait={wait:.3f}'.rstrip('0').rstrip('.'), end))
            require(state['job_id'] == jid and state['engine'] == engine)
            require(state.get('net_policy') in (None, 'none'))
            if state['status'] == 'done':
                break
            require(state['status'] in ('queued', 'running'))
            time.sleep(min(.01, remaining(end)))
        envelope = parse(self.call(path + '/metadata', end))
        return envelope, lambda key, cap: self.call(path + '/artifacts/' + key, end, cap)


class DirectAPI(HTTP):
    """Single synchronous POST of one selected layer to an operator-defined API."""
    def submit(self, engine, data, end, *, pdf=True):
        require(engine in ENGINES)
        sha = digest(data).hex()
        headers = {'Accept': 'application/json', 'X-Analysis-Engine': engine,
                   'X-Input-SHA256': sha, 'X-Timeout-Ms': str(max(1, int(remaining(end) * 1000)))}
        raw = self.request(self.url.path or '/', end, 12 << 20, data,
                           'application/pdf' if pdf else 'application/octet-stream', 200, headers)
        reply = parse(raw)
        require(set(reply) == {'schema', 'engine', 'input_sha256', 'status', 'detections', 'buffers', 'files'})
        require(reply['schema'] == 'clam-analysis/1' and reply['status'] == 'ok'
                and reply['engine'] == engine and reply['input_sha256'] == sha)
        return reply, None


# A BBH2 action names a local capability. URLs and credentials stay operator-owned.
TOOLS = {'titanarum': 1, 'redtusk': 2, 'williamtells': 4}
ARGON = 8
PDF = 128


class RulePlan:
    """Compile each enrich rule independently so one gate cannot satisfy another."""
    def __init__(self, source, engine, compile_rules):
        definitions = parse(source)
        require(isinstance(definitions, list) and definitions)
        ids = [r['id'] for r in definitions]
        require(len(ids) == len(set(ids)) and set(ids) <= RULES.keys())
        self.gates = []
        ordinary = []
        for rule in definitions:
            if 'enrich' not in rule:
                ordinary.append(rule)
                continue
            spec = rule['enrich']
            require(set(spec) == {'when', 'tool', 'input', 'as', 'contract'})
            require(spec['tool'] == engine and spec['input'] == 'payload' and spec['contract'] == 'bytes')
            require(spec['as'] in BUFFERS and spec['when'] in rule['strings'])
            require(rule['strings'][spec['when']].get('buffer') == 'payload')
            compiled = compile_rules(json.dumps([rule]))
            require(callable(getattr(compiled, 'scan_enriched_obj', None)))
            self.gates.append((rule['id'], spec['as'], compiled))
        self.ordinary = compile_rules(json.dumps(ordinary)) if ordinary else None

    def scan_obj(self, value):
        return self.ordinary.scan_obj(value) if self.ordinary else '[]'

    def select(self, engine, data, action):
        direct = action & 7
        require(direct in (0, TOOLS[engine]))
        require(action & 15 and not (action & ~143))
        doc = {'payload': data}
        pending = []
        if action & ARGON:
            require(self.gates)
            for rid, name, compiled in self.gates:
                out = compiled.scan_enriched_obj(doc)
                require(parse(out.detections) == [])
                requests = out.enrichments
                if not requests:
                    continue
                require(len(requests) == 1)
                req = requests[0]
                require(req.tool == engine and req.rule_id == rid and req.as_buffer == name
                        and req.contract == 'bytes' and req.input_path is None and req.input_bytes == data)
                pending.append((rid, name, compiled))
        if not direct and not pending:
            return None
        return Resume(self.ordinary, doc, pending)


class Resume:
    def __init__(self, ordinary, doc, pending):
        self.ordinary = ordinary
        self.doc = doc
        self.pending = pending

    def scan_obj(self, value):
        matches = parse(self.ordinary.scan_obj(value)) if self.ordinary else []
        require(isinstance(matches, list))
        for rid, name, compiled in self.pending:
            if name not in value:
                continue
            out = compiled.scan_enriched_obj(self.doc, {name: value[name]})
            require(not out.enrichments)
            found = parse(out.detections)
            require(isinstance(found, list) and all(d['rule_id'] == rid for d in found))
            matches.extend(found)
        return json.dumps(matches)


def dispatch(backend, engine, rules, data, end, count, budget, action):
    if action is not None:
        rules = rules.select(engine, data, action)
        if rules is None:
            return [], [], []
    remaining(end)
    if action is not None and not action & PDF:
        envelope, fetch = backend.submit(engine, data, end, pdf=False)
    else:
        envelope, fetch = backend.submit(engine, data, end)
    remaining(end)
    return analyze(engine, data, envelope, fetch, rules, count, budget)


def node_type(node):
    return node.get('_type', node.get('type'))


def analyze(engine, data, envelope, fetch, rules, max_files, budget):
    """Map host-validated output. Only the selected engine can supply each signal."""
    hexdigest = digest(data).hex()
    require(engine in ENGINES and envelope['engine'] == engine and envelope['status'] == 'ok'
            and envelope['input_sha256'] == hexdigest)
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

    if fetch is None:
        codes = {'js_indicator.executable_dropper': 3} if engine == 'titanarum' else {}
        for field, limit in [('detections', 32), ('buffers', 256), ('files', max_files)]:
            require(isinstance(envelope[field], list) and len(envelope[field]) <= limit)
        for code in envelope['detections']:
            require(code in codes)
            hit(codes[code])
        for buf in envelope['buffers']:
            require(set(buf) == {'name', 'data_b64'} and buf['name'] in BUFFERS)
            require(0 < len(buf['data_b64']) <= 349528)
            add(buf['name'], base64.b64decode(buf['data_b64'], validate=True))
        for item in envelope['files']:
            require(set(item) == {'kind', 'bytes', 'sha256', 'data_b64'})
            size = item['bytes']
            require(type(size) is int and 5 < size <= budget - used)
            require(len(item['data_b64']) == 4 * ((size + 2) // 3))
            raw = base64.b64decode(item['data_b64'], validate=True)
            require(len(raw) == size and digest(raw).hex() == item['sha256'] != hexdigest)
            files.append(({'embedded': 16, 'decoded': 17}[item['kind']], raw))
            used += size
        return hits, [(BUFFERS[k], v) for k, v in buffers.items()], files

    require(isinstance(envelope['artifacts'], list) and isinstance(envelope['warnings'], list))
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


def handle(conn, backend, engine, rules, *, watchdog=False):
    start = time.monotonic()
    conn.settimeout(min(backend.total, .75))
    prefix, size, depth, count, ms, budget = REQUEST.unpack(read_exact(conn, REQUEST.size))
    require(prefix[:4] in (b'BBH1', b'BBH2') and 0 < size <= MAX and count <= 8 and budget <= MAX and 0 < ms <= 60000)
    end = start + min(ms / 1000, backend.total)
    if watchdog:
        # Keep SIG_DFL so a wedged native matcher cannot retain a worker slot.
        signal.setitimer(signal.ITIMER_REAL, remaining(end) + .05)
    conn.settimeout(remaining(end))
    try:
        action = read_exact(conn, 1)[0] if prefix[:4] == b'BBH2' else None
        data = read_exact(conn, size)
        require(not conn.recv(1) and digest(data) == prefix[20:])
        remaining(end)
        packet = encode(prefix, *dispatch(backend, engine, rules, data, end, count, budget, action))
        if time.monotonic() >= end:
            raise TimeoutError()
    except Exception as exc:
        # Never log exception text, worker output, job tokens or document content.
        print(f'analysis hook {engine} failed ({type(exc).__name__})', file=sys.stderr, flush=True)
        packet = REPLY.pack(prefix, 1 if isinstance(exc, TimeoutError) else 2, 0, 0, 0, 0)
    if time.monotonic() >= end:
        packet = REPLY.pack(prefix, 1, 0, 0, 0, 0)
    conn.settimeout(max(.001, end - time.monotonic()))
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
                        signal.setitimer(signal.ITIMER_REAL, backend.total + .05)
                        handle(conn, backend, engine, rules, watchdog=True)
                    finally:
                        os._exit(0)
        finally:
            os.unlink(path)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--socket', required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--endpoint', help='Blastbox jobs API origin')
    target.add_argument('--api-url', help='single POST endpoint for clam-analysis/1')
    parser.add_argument('--connect-timeout-ms', type=int, default=750)
    parser.add_argument('--read-timeout-ms', type=int, default=750)
    parser.add_argument('--total-timeout-ms', type=int, default=750)
    parser.add_argument('--poll-wait-ms', type=int, default=250)
    parser.add_argument('--engine', required=True, choices=ENGINES)
    parser.add_argument('--rules', type=Path, required=True)
    args = parser.parse_args()
    import argon_matrix
    token = os.environ['CLAMAV_ANALYSIS_API_KEY' if args.api_url else 'BLASTBOX_API_KEY']
    require(token and token.strip() == token)
    source = args.rules.read_text()
    limits = dict(connect_ms=args.connect_timeout_ms, read_ms=args.read_timeout_ms, total_ms=args.total_timeout_ms)
    backend = (DirectAPI(args.api_url, token, **limits) if args.api_url else
               Blastbox(args.endpoint, token, poll_ms=args.poll_wait_ms, **limits))
    serve(args.socket, backend, args.engine, RulePlan(source, args.engine, argon_matrix.RuleSet))
