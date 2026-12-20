"""Check actual .argon activation before and after a clamd reload."""
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    sock = root / "scan.sock"
    sample = root / "sample"
    sample.write_bytes(b"CLAM-ARGON-LOCAL-MARKER")
    db = root / "db"
    db.mkdir()
    rule = db / "local.argon"
    original = Path("native-argon/examples/local.argon").read_text()
    rule.write_text(original)
    conf = root / "clamd.conf"
    conf.write_text(f"""Foreground yes
LocalSocket {sock}
DatabaseDirectory {db}
CVDCertsDirectory {Path.cwd()}/certs
MaxThreads 2
""")

    def command(cmd):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(5)
            conn.connect(str(sock))
            conn.sendall(b"z" + cmd.encode() + b"\0")
            return conn.makefile("rb").read().decode().strip("\0")

    process = subprocess.Popen([sys.argv[1], "-c", conf])
    try:
        for _ in range(200):
            if sock.exists() or process.poll() is not None:
                break
            time.sleep(.025)
        assert sock.exists()
        assert "Argon.Test.LocalMarker.UNOFFICIAL FOUND" in command(f"SCAN {sample}")
        rule.write_text(original.replace("LocalMarker", "AfterReload"))
        assert "RELOADING" in command("RELOAD")
        for _ in range(100):
            reply = command(f"SCAN {sample}")
            if "Argon.Test.AfterReload.UNOFFICIAL FOUND" in reply:
                break
            time.sleep(.05)
        assert "Argon.Test.AfterReload.UNOFFICIAL FOUND" in reply, reply
        print("PASS native .argon reload")
    finally:
        process.terminate()
        process.wait(timeout=10)
