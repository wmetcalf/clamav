"""Opt-in local cold-worker integration. See native-argon/README.md."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

SOURCE = b'"From: sender@example.invalid\r\nSubject: BBOuterMarker\r\n\r\nBlastbox ""child"" only\r\n"'
CHILD = b'Blastbox "child" only'


@pytest.fixture
def local_worker(monkeypatch, engine):
    if os.environ.get("BLASTBOX_TEST_LOCAL_CALLOUT") != "1":
        pytest.skip(
            "opt in with BLASTBOX_TEST_LOCAL_CALLOUT=1, see native-argon/README.md"
        )
    for name in list(os.environ):
        if name.startswith(("BLASTBOX_", "DOCKER_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    monkeypatch.setenv("BLASTBOX_WORKER_RUNTIME", "runsc")
    monkeypatch.setenv("BLASTBOX_REQUIRE_SECURE_RUNTIME", "1")
    images = {
        "email-convert": "email-convert:dev",
        "email-render": "email-render:dev",
        "titanarum": "titanarum-cold-worker:dev",
        "ics-ics-baby": "ics-ics-baby:dev",
        "violetsvg": "violetsvg:argon-local",
        "clippyshot": "clippyshot-cold-worker:argon-gvisor",
        "redtusk": "redtusk-burst-worker:agent",
    }
    return {
        name: subprocess.check_output(
            ["docker", "image", "inspect", tag, "--format", "{{.Id}}"], text=True
        ).strip()
        for name, tag in images.items()
        if name == engine
    }


def pdf():
    stream = b"BT /F1 16 Tf 50 700 Td (BBOuterMarker signed fixture) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
    ]
    data = b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n%s\nendobj\n" % (i, obj)
    start = len(data)
    data += b"xref\n0 6\n0000000000 65535 f \n"
    for offset in offsets:
        data += b"%010d 00000 n \n" % offset
    return (
        data + b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % start
    )


ICS = b"\r\n".join(
    [
        b"BEGIN:VCALENDAR",
        b"VERSION:2.0",
        b"PRODID:-//Test//Calendar//EN",
        b"METHOD:REQUEST",
        b"BEGIN:VEVENT",
        b"UID:fixture@example.invalid",
        b"DTSTAMP:20261201T120000Z",
        b"DTSTART:20270120T120000Z",
        b"DTEND:20270120T123000Z",
        b"ORGANIZER:mailto:sender@example.invalid",
        b"ATTENDEE:mailto:recipient@example.invalid",
        b"SUMMARY:BBOuterMarker",
        b"DESCRIPTION:Calendar fixture",
        b"END:VEVENT",
        b"END:VCALENDAR",
        b"",
    ]
)


def message(invite):
    from email.message import EmailMessage
    from email.policy import SMTP

    msg = EmailMessage(policy=SMTP)
    msg["From"] = "sender@example.invalid"
    msg["To"] = "recipient@example.invalid"
    msg["Subject"] = "BBOuterMarker"
    msg.set_content("Meeting details")
    msg.add_alternative(
        "<html><body><h1>Meeting details</h1></body></html>", subtype="html"
    )
    if invite:
        msg.add_attachment(
            ICS,
            maintype="text",
            subtype="calendar",
            filename="invite.ics",
            params={"method": "REQUEST"},
        )
    return msg.as_bytes()


def office():
    import io
    import docx

    doc = docx.Document()
    doc.add_paragraph("Office document fixture")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


@pytest.mark.parametrize(
    "engine,case",
    [
        ("email-convert", "quoted"),
        ("email-render", "eml"),
        ("titanarum", "pdf"),
        ("email-render", "html"),
        ("email-render", "invite"),
        ("email-render", "ics"),
        ("ics-ics-baby", "ics"),
        ("violetsvg", "svg"),
        ("clippyshot", "docx"),
        ("redtusk", "docx"),
    ],
)
def test_dispatch_and_rescan(local_worker, tmp_path, engine, case, monkeypatch):
    import uvicorn

    from blastbox.host import attest
    from blastbox.host.blobs.local import LocalBlobStore
    from blastbox.host.dispatch import Dispatcher, EngineSpec
    from blastbox.host.ingress.app import build_app
    from blastbox.host.jobs.base import JobStatus
    from blastbox.host.jobs.memory import InMemoryJobStore
    from blastbox.limits import Limits

    scan = Path(os.environ["CALLOUT_CLAMSCAN"]).resolve(strict=True)
    certs = Path(os.environ["CALLOUT_CERTS"]).resolve(strict=True)
    sample = tmp_path / "input"
    source = (
        office()
        if case == "docx"
        else {
            "quoted": SOURCE,
            "eml": SOURCE[1:-1].replace(b'""', b'"'),
            "pdf": pdf(),
            "svg": b'<svg xmlns="http://www.w3.org/2000/svg" width="127" height="64"><rect width="20" height="10"/></svg>',
            "html": message(False),
            "invite": message(True),
            "ics": ICS,
        }[case]
    )
    sample.write_bytes(source)
    db = tmp_path / "test.ldb"
    route = "Blastbox.Route.Local"
    marker = {
        "svg": "<svg",
        "pdf": "%PDF-",
        "docx": "PK",
        "ics": "BEGIN:VCALENDAR",
        "html": "From: sender@",
        "invite": "From: sender@",
    }.get(case, "BBOuterMarker")
    pattern = (
        "0:" if case in ("svg", "pdf", "docx", "ics", "html", "invite") else ""
    ) + marker.encode().hex()
    db.write_text(f"{route};Target:0;0;{pattern}\n")
    if engine == "email-convert":
        with db.open("a") as f:
            f.write(f"Test.Child;Target:0;0;{CHILD.hex()}\n")
    args = [scan, f"--cvdcertsdir={certs}", "--no-summary", "-z", "-d", db]
    token = secrets.token_hex(32)
    key = attest.load_or_create_key(tmp_path / "keys/dispatcher.key")
    pin = tmp_path / "pin.pem"
    pin.write_text(key.public_key_pem)
    root = tmp_path / "jobs"
    root.mkdir()
    store = InMemoryJobStore()
    blobs = LocalBlobStore(root)
    limits = Limits()
    app = build_app(
        job_store=store,
        job_root=root,
        allowed_engines=set(local_worker),
        limits=limits,
        api_key=token,
        blob_store=blobs,
    )
    dispatcher = Dispatcher(
        job_store=store,
        job_root=root,
        limits=limits,
        blob_store=blobs,
        attest_key=key,
        engines={
            name: EngineSpec(
                name=name, image=image, worker_argv=[], allowed_param_keys=frozenset()
            )
            for name, image in local_worker.items()
        },
        worker_timeout_s=52,
    )
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off"))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    url = f"http://127.0.0.1:{sock.getsockname()[1]}"
    ingress = threading.Thread(
        target=server.run, kwargs={"sockets": [sock]}, daemon=True
    )
    stop = threading.Event()

    def dispatch():
        while not stop.wait(0.02):
            dispatcher.dispatch_once()

    worker = threading.Thread(target=dispatch, daemon=True)
    ingress.start()
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while not server.started:
            assert time.monotonic() < deadline
            time.sleep(0.02)
        for k, v in dict(
            CLAMAV_ARGON_ENGINE=engine,
            CLAMAV_ARGON_BLASTBOX_URL=url,
            CLAMAV_ARGON_PIN=str(pin),
            CLAMAV_ARGON_ROUTE=route,
            BLASTBOX_API_KEY=token,
            CLAMAV_ANALYSIS_TIMEOUT_MS="55000",
            CLAMAV_ANALYSIS_BUDGET_MS="60000",
        ).items():
            monkeypatch.setenv(k, v)
        if engine == "email-convert":
            args.extend(["-d", "native-argon/examples/mail.argon"])
        else:
            rule = tmp_path / "output.argon"
            field, value = (
                ("report.content_type", "application/pdf")
                if engine == "titanarum"
                else ("report.metadata.fields.remote_content", "blocked")
            )
            if case in ("invite", "ics") and engine == "email-render":
                field, value = "report.metadata.fields.calendar_artifact", "calendar"
            if engine == "ics-ics-baby":
                field, value = "report.metadata.fields.method", "REQUEST"
            if case == "svg":
                field, value = "report.fields.width", "127"
            if case == "docx":
                field, value = "report.content_type", "wordprocessingml"
            rule.write_text(
                json.dumps(
                    [
                        {
                            "id": "Test:Report",
                            "strings": {
                                "gate": {"buffer": "payload", "content": marker},
                                "answer": {"path": field, "content": value},
                            },
                            "enrich": {
                                "when": "gate",
                                "tool": engine,
                                "input": "payload",
                                "as": "report",
                                "contract": "json",
                            },
                            "condition": "gate and answer",
                        }
                    ]
                )
            )
            args.extend(["-d", rule])
        miss = tmp_path / "miss"
        miss.write_bytes(
            b"BBOuterMarker" if engine == "titanarum" else b"ordinary example"
        )
        subprocess.run([*args, miss], check=True, timeout=10)
        if engine == "email-convert":
            miss.write_bytes(b"x" * (9 << 20))
            subprocess.run([*args, miss], check=True, timeout=10)
        assert not store.list()
        proc = subprocess.run(
            [*args, sample], capture_output=True, text=True, timeout=65
        )
        print(proc.stdout, proc.stderr)
        jobs = store.list()
        print(
            [
                (j.engine, j.status, j.worker_runtime, getattr(j, "error", None))
                for j in jobs
            ]
        )
        assert len(jobs) == 1
        job = jobs[0]
        assert job.status == JobStatus.DONE and job.worker_runtime == "runsc"
        with blobs.open_output(job.job_id, "metadata.json") as stream:
            meta = json.load(stream)
        artifacts = {item["id"]: item for item in meta["artifacts"]}

        def verified_bytes(key):
            artifact = artifacts[key]
            with blobs.open_output(job.job_id, artifact["path"]) as stream:
                data = stream.read()
            assert len(data) == artifact["bytes"]
            assert hashlib.sha256(data).hexdigest() == artifact["sha256"]
            return data

        if engine in ("ics-ics-baby", "email-render", "clippyshot"):
            from PIL import Image
            import io

            images = {key for key, item in artifacts.items() if item["kind"] == "image"}
            assert images
            for key in images:
                with Image.open(io.BytesIO(verified_bytes(key))) as image:
                    image.verify()
            if engine == "ics-ics-baby":
                assert {"preview-png", "owa-png"} <= images
            if engine == "email-render" and case in ("invite", "ics"):
                fields = meta["payload"]["metadata"]["fields"]
                assert fields["calendar_rendered"] and fields["calendar_count"] == 1
                captures = json.loads(verified_bytes("calendar"))["captures"]
                roles = {capture["role"] for capture in captures}
                assert "native" in roles
                if case == "invite":
                    assert {
                        "email-body",
                        "calendar-001",
                        "attachment-inventory",
                    } <= roles
                for capture in captures:
                    assert capture["image_artifact_ids"]
                    assert set(capture["image_artifact_ids"]) <= images
        assert meta["input_sha256"] == hashlib.sha256(source).hexdigest()
        assert route not in proc.stdout
        if engine == "email-convert":
            assert proc.returncode == 1
            assert "Test.Child.UNOFFICIAL FOUND" in proc.stdout
            assert "Argon.Test.Mail.UNOFFICIAL FOUND" in proc.stdout
        else:
            assert proc.returncode == 1
            assert "Argon.Test.Report.UNOFFICIAL FOUND" in proc.stdout
        if engine == "email-convert":
            # Without any .argon rule the route still scans the returned file.
            standalone = args[:-2]
            standalone.remove("-z")
            first = subprocess.run(
                [*standalone, sample], capture_output=True, text=True, timeout=65
            )
            assert (
                first.returncode == 1 and "Test.Child.UNOFFICIAL FOUND" in first.stdout
            ), first
            assert route not in first.stdout
            # An independent key cannot authorize either the report or the child.
            other = attest.load_or_create_key(tmp_path / "keys/other.key")
            pin.write_text(other.public_key_pem)
            bad = subprocess.run(
                [*args, sample], capture_output=True, text=True, timeout=65
            )
            assert bad.returncode == 2 and "FOUND" not in bad.stdout, bad
            assert len(store.list()) == 3
    finally:
        stop.set()
        server.should_exit = True
        worker.join(20)
        ingress.join(10)
        sock.close()
