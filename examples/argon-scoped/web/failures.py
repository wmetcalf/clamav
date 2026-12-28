"""Check unavailable workers in disposable network-isolated containers only."""

import pathlib
import time

from bench import docker, execute, sandbox, setup, stage


def stop(d, exe):
    docker(
        "exec",
        "-u",
        "www-data",
        d,
        "bash",
        "-ec",
        """for f in /proc/[0-9]*/exe; do
        if test "$(readlink "$f")" = /opt/argon/"""
        + exe
        + """; then
            x=${f%/exe};kill -TERM "${x##*/}";exit 0
        fi
    done;exit 1""",
    )
    time.sleep(0.1)


with sandbox("none") as client:
    docker("cp", pathlib.Path(__file__).with_name("origin.py"), client + ":/origin.py")
    docker("exec", "-d", client, "python3", "/origin.py")
    for app, port in [("nginx", 8181), ("apache", 8182)]:
        with sandbox("container:" + client) as d:
            setup(d, app, "http")

            def post(args, port=port, d=d, route=""):
                return execute(
                    d,
                    f"curl --max-time 10 -so /dev/null -w '%{{http_code}}' {args} http://127.0.0.1:{port}/{route}",
                )

            normal = "-F upload=@/fixtures/cross.zip"
            assert post(normal) == "204"
            stop(d, "worker")
            missing = post(normal)
            assert missing == "403", missing
            assert post("-d ok") == "204"
            docker("exec", "-d", "-u", "www-data", d, "/opt/argon/run-worker")
            for _ in range(50):
                if post(normal) == "204":
                    break
                time.sleep(0.1)
            else:
                raise AssertionError("worker failed to recover its socket")
            stop(d, "http-guard")
            upstream = post("-d ok")
            assert upstream in ("502", "503", "504"), upstream
            print(
                app,
                "worker unavailable",
                missing,
                "HTTP inspection unavailable",
                upstream,
            )

        # Older stages may contain only the proxy.
        if (stage / "libargon_http.so").exists():
            with sandbox("container:" + client) as d:
                setup(d, app, "native")
                execute(
                    d,
                    "test ! -e /run/argon/session.sock && test -s /run/argon/sessions.v2",
                )
                # An accidental second initialization must leave live sessions intact.
                assert post("-D /tmp/headers -d ok", d=d, route="begin") == "204"
                assert (
                    execute(
                        d,
                        "if /opt/argon/http-guard --init-sessions 2>/dev/null; then echo reset; else echo protected; fi",
                    )
                    == "protected"
                )
                assert (
                    post(
                        r"""-H "Cookie: $(grep -Eo '__Host-argon=[0-9a-f]{32}' /tmp/headers)" -d ok""",
                        d=d,
                        route="finish",
                    )
                    == "403"
                )
                assert post("-d ok", d=d, route="finish") == "204"
                print(app, "duplicate initialization refused and session intact")
