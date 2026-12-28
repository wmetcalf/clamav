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

            def post(args, port=port, d=d):
                return execute(
                    d,
                    f"curl --max-time 10 -so /dev/null -w '%{{http_code}}' {args} http://127.0.0.1:{port}/",
                )

            normal = "-F upload=@/fixtures/cross.zip"
            assert post(normal) == "204"
            stop(d, "worker")
            missing = post(normal)
            assert missing == "403", missing
            assert post("-d ok") == "204"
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
                stop(d, "http-guard")
                assert post("-d ok", d=d) == "204"
                assert post("-d ok -H 'X-Inspect: argon-header-marker'", d=d) == "403"
                assert (
                    post("-d ok -H 'Cookie: __Host-argon=" + "1" * 32 + "'", d=d)
                    == "503"
                )
                assert (
                    execute(
                        d,
                        f"curl --max-time 10 -so /dev/null -w '%{{http_code}}' -d ok http://127.0.0.1:{port}/begin",
                    )
                    == "503"
                )
                print(app, "native session lookup and commit failed closed")
