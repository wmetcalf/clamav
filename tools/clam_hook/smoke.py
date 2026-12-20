"""Run an opt-in clamscan build against a local deterministic broker and inert PDF."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading

from broker import REQUEST, read_exact, digest, encode


def pdf():
    data = b'%PDF-1.4\n'
    offsets = []
    for obj in (b'<< /Type /Catalog /Pages 2 0 R >>',
                b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
                b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>'):
        offsets.append(len(data))
        data += b'%d 0 obj\n' % len(offsets) + obj + b'\nendobj\n'
    pos = len(data)
    data += b'xref\n0 4\n0000000000 65535 f \n'
    for offset in offsets:
        data += b'%010d 00000 n \n' % offset
    return data + b'trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % pos


def smoke(binary):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        data = pdf()
        path = folder/'sample.pdf'
        path.write_bytes(data)
        child = b'CLAMHOOK-TEST-CHILD-MARKER'
        db = folder/'fixture.ndb'
        db.write_text('Hook.Child:0:*:' + child.hex() + '\n')
        ldb = folder/'fixture.ldb'
        trigger = 'Hook.Trigger;Engine:51-255,Target:0,External:titanarum;0&1;255044462d;'
        ldb.write_text(trigger + b'not in fixture'.hex() + '\n')
        address = str(folder/'broker.sock')
        args = [binary, '--cvdcertsdir=' + str(Path(__file__).resolve().parents[2]/'certs'), '-d', str(db), '-d', str(ldb), '--allmatch', '--no-summary', str(path)]
        env = os.environ.copy()
        env.pop('CLAMAV_ANALYSIS_SOCKET', None)

        def scan():
            return subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, timeout=15)

        baseline = scan()
        if baseline.returncode != 0:
            raise RuntimeError(baseline.stdout)
        env['CLAMAV_ANALYSIS_SOCKET'] = address
        env['CLAMAV_ANALYSIS_TRIGGER'] = 'rules'
        miss = scan()
        if miss.returncode != 0:
            raise RuntimeError('nonmatching signature reached broker: ' + miss.stdout)
        ldb.write_text(trigger + b'/Catalog'.hex() + '\n')
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(address)
            listener.listen()
            listener.settimeout(10)
            errors = []

            def peer():
                try:
                    with listener.accept()[0] as conn:
                        conn.settimeout(2)
                        prefix, length, depth, *_ = REQUEST.unpack(read_exact(conn, REQUEST.size))
                        if prefix[:4] != b'BBH2' or read_exact(conn, 1) != bytes([129]):
                            raise ValueError('missing Titan PDF action')
                        if depth or prefix[20:] != digest(data) or read_exact(conn, length) != data or conn.recv(1):
                            raise ValueError('unexpected layer')
                        conn.sendall(encode(prefix, [1, 3], [(1, b'test')], [(16, child)]))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=peer, daemon=True)
            thread.start()
            result = scan()
            thread.join(11)
            expected = ['Argon.PDF.CredentialLanguage', 'Blastbox.PDF.ExecutableDropper', 'Hook.Child']
            if errors or thread.is_alive() or 'Hook.Trigger' in result.stdout or result.returncode != 1 or any(s not in result.stdout for s in expected):
                raise RuntimeError((errors, result.stdout))
        missing = scan()
        if missing.returncode != 2:
            raise RuntimeError('missing broker must fail: ' + missing.stdout)
        print('PASS: disabled, gate miss, gate hit, all-match, nested child, unavailable broker')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('clamscan')
    smoke(parser.parse_args().clamscan)
