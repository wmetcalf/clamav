"""Run against isolated Linux cgroup v2 containers. Client and origin run outside the measured cgroup."""

import contextlib
import json
import os
import pathlib
import subprocess as sp
import sys
import threading
import time

P = pathlib.Path
stage = P(os.environ["STAGE"])
image = os.environ.get("IMAGE", "argon-waf-test:local")


def docker(*args):
    return sp.check_output(["docker", *map(str, args)], text=True).strip()


@contextlib.contextmanager
def sandbox(network):
    cpus = os.getenv("CLIENT_CPUS" if network == "none" else "SERVER_CPUS")
    d = docker(
        "run",
        *(["--cpuset-cpus", cpus] if cpus else []),
        "--network",
        network,
        "--tmpfs",
        "/run/argon:rw,noexec,nosuid,nodev,size=16m",
        "-d",
        image,
        "sleep",
        "1800",
    )
    try:
        yield d
    except Exception:
        print(
            execute(d, "tail -10 /tmp/*errors.log 2>/dev/null || true"), file=sys.stderr
        )
        raise
    finally:
        docker("rm", "-f", d)


def execute(d, cmd):
    return docker("exec", d, "bash", "-ec", cmd)


def setup(d, app, mode):
    docker(
        "cp",
        os.environ["SOCKET_STAGE"]
        if mode == "socket"
        else (os.environ["PREV"] if mode == "prev" else stage),
        d + ":/opt/argon",
    )
    docker("cp", os.environ["WORK"] + "/benign", d + ":/fixtures")
    execute(
        d,
        "install -d -o www-data -m700 /var/tmp/argon /run/argon; chmod -R a+rX /fixtures",
    )
    if mode != "cold":
        execute(d, "sed -i 's/inspect-upload/inspect-client/' /opt/argon/common.conf")
        docker("exec", "-d", "-u", "www-data", d, "/opt/argon/run-worker")
        execute(
            d,
            "for i in {1..100};do test ! -S /run/argon/scan.sock || exit 0;sleep .05;done;exit 1",
        )
    if mode in ("native", "socket", "prev"):
        execute(
            d,
            """sed -i '1i load_module /opt/argon/ngx_http_argon_module.so;' /opt/argon/nginx.conf
sed -i '/location /i proxy_set_header Cookie $http_cookie; proxy_set_header Accept-Encoding "";' /opt/argon/nginx.conf
sed -i '1i LoadModule argon_module /opt/argon/mod_argon.so' /opt/argon/apache.conf""",
        )
    if mode in ("native", "prev"):
        docker("exec", "-u", "www-data", d, "/opt/argon/http-guard", "--init-sessions")
    if mode == "socket":
        docker("exec", "-d", "-u", "www-data", d, "/opt/argon/http-guard", "--sessions")
        execute(
            d,
            "for i in {1..100};do test ! -S /run/argon/session.sock || exit 0;sleep .05;done;exit 1",
        )
    if mode == "http":
        execute(d, "sed -i 's/8183/8184/g' /opt/argon/{nginx,apache}.conf")
        docker(
            "exec",
            "-d",
            "-u",
            "www-data",
            d,
            "/opt/argon/http-guard",
            "/opt/argon/http.json",
        )
        time.sleep(0.25)
    if app == "nginx":
        execute(d, "nginx -c /opt/argon/nginx.conf")
    else:
        execute(d, "apache2 -f /opt/argon/apache.conf")
    time.sleep(0.3)


def mem(cg):
    m = {
        k: int(v)
        for k, v in (x.split() for x in (cg / "memory.stat").read_text().splitlines())
    }
    return (int((cg / "memory.current").read_text()) - m["file"] + m["shmem"]) / 1048576


def cpu(cg):
    return int((cg / "cpu.stat").read_text().split()[1])


def measure(client, d, app, mode, panel, n, run):
    pid = docker("inspect", "--format", "{{.State.Pid}}", d)
    path = next(
        l.split("::")[1]
        for l in P("/proc", pid, "cgroup").read_text().splitlines()
        if l.startswith("0::")
    )
    cg = P("/sys/fs/cgroup" + path)
    port = 8181 if app == "nginx" else 8182

    def load(size):
        return json.loads(
            docker(
                "exec",
                client,
                "python3",
                "/load.py",
                port,
                size,
                4,
                panel,
                mode,
                os.environ.get("LOAD_MODE", "original"),
            )
        )

    assert load(40)["errors"] == 0
    samples = [mem(cg)]
    done = threading.Event()

    def monitor():
        while not done.wait(0.005):
            samples.append(mem(cg))

    t = threading.Thread(target=monitor)
    t.start()
    try:
        before = cpu(cg)
        result = load(n)
        usec = cpu(cg) - before
    finally:
        done.set()
        t.join()
    result.update(
        server=app,
        mode=mode,
        panel=panel,
        run=run,
        count=n,
        cpu_ms=usec / n / 1000,
        peak=max(samples),
        idle=samples[0],
        end=mem(cg),
    )
    print(json.dumps(result), flush=True)
    assert not result["errors"]


def main():
    with sandbox("none") as client:
        docker("cp", os.environ["WORK"] + "/benign", client + ":/fixtures")
        for f in ["origin.py", "load.py"]:
            docker("cp", P(__file__).with_name(f), client + ":/" + f)
        docker("exec", "-d", client, "python3", "/origin.py")
        for i in range(int(os.getenv("RUNS", "3"))):
            modes = sys.argv[1:] or ["cold", "warm", "http"]
            for app in os.getenv("SERVERS", "nginx,apache").split(","):
                assert app in ("nginx", "apache")
                for mode in modes[i % len(modes) :] + modes[: i % len(modes)]:
                    with sandbox("container:" + client) as d:
                        setup(d, app, mode)
                        if i == 0 and mode == "warm":
                            print(
                                execute(
                                    d,
                                    "cd /opt/argon;LD_LIBRARY_PATH=$PWD/lib CVD_CERTS_DIR=$PWD/certs python3 parity.py",
                                ),
                                file=sys.stderr,
                            )
                        if i == 0:
                            script = execute(
                                d,
                                'cd /fixtures;sed "s/8181,8182/'
                                + ("8181" if app == "nginx" else "8182")
                                + '/" /opt/argon/verify.py >/tmp/check.py;python3 /tmp/check.py web',
                            )
                            print(app, mode, script, file=sys.stderr)
                        if mode in ("http", "native", "socket", "prev") and i == 0:
                            print(
                                execute(
                                    d,
                                    "python3 /opt/argon/transactions.py "
                                    + str(8181 if app == "nginx" else 8182),
                                ),
                                file=sys.stderr,
                            )
                        sizes = {
                            "upload": 400,
                            "http": 1000,
                            "get": 5000,
                            "session": 2000,
                        }
                        for panel in os.getenv("PANELS", "upload,http").split(","):
                            n = int(os.getenv(panel[0].upper(), sizes[panel]))
                            if panel == "upload":
                                n = int(os.getenv("N", n))
                            measure(client, d, app, mode, panel, n, i)
                        execute(d, 'test -z "$(ls -A /var/tmp/argon)"')


if __name__ == "__main__":
    main()
