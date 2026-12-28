"""Check real scan output or an isolated ModSecurity upload endpoint."""
from pathlib import Path
import json, subprocess, sys
cases = "pair reverse nested duplicates otherdir cross parent longdir renamed exe dll fake invalid both marker wrongmachine ambiguous deep backslash notdll".split()
positive = set("pair reverse nested duplicates both backslash".split())
incomplete = {"invalid","deep","ambiguous"}
native = {"marker","both","deep"}
def blocked(k):
    return k in positive | incomplete | native
def http(port, names, expected=None):
    cmd=["curl","-sS","--max-time","12","-o","/dev/null","-w","%{http_code}"]
    for i,k in enumerate(names):
        cmd+=["-F",f"upload{i}=@{k}.zip"]
    code=subprocess.check_output(cmd+[f"http://127.0.0.1:{port}/"],text=True)
    assert code==(expected or ("403" if any(map(blocked,names)) else "204")), (port,names,code)
if sys.argv[1]=="web":
    for port in [8181,8182]:
        for name in cases:http(port,[name])
        http(port,["exe","dll"])
        http(port,["cross","nested"])
        http(port, ["cross"] * 8)
        http(port, ["cross"] * 9, "400")
        http(port, ["cross"] * 101, "400")
        print(port,"25 checks passed")
else:
    for order in (cases,cases[::-1]):
        p=subprocess.run([sys.argv[1],"test.ndb",sys.argv[2],*[k+".zip" for k in order]],capture_output=True,text=True)
        assert p.returncode==2 and not p.stderr,(p.returncode,p.stderr[:500])
        rows=list(map(json.loads,p.stdout.splitlines()))
        assert len(rows)==len(cases)
        for k,row in zip(order,rows):
            assert row["file"]==k+".zip" and row["clamav_alert"]==(k in native),row
            r=row["correlation"]
            assert r["complete"]==(k not in incomplete),row
            assert len(r["matches"])==(2 if k=="duplicates" else int(k in positive)),row
            for m in r["matches"]:
                assert m["group"][0]=="bin" and m["key"]=="helper.dll" and m["left"]!=m["right"]
            if k=="duplicates":assert len({m['scope_id'] for m in r["matches"]})==2
    print("20 archives passed in both root orders")
    # Only the central directory name changes. The local PE is still scanned.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        raw = bytearray(Path("pair.zip").read_bytes())
        raw[raw.index(b"PK\x01\x02") + 46] ^= 1
        archive = Path(tmp) / "ambiguous-name.zip"
        archive.write_bytes(raw)
        p = subprocess.run([sys.argv[1], "test.ndb", sys.argv[2], archive],
                           capture_output=True, text=True)
        assert p.returncode == 2 and not json.loads(p.stdout)["correlation"]["complete"]
        import zipfile
        exe = Path("app.exe").read_bytes()
        assert b"helper.dll\0" in exe
        implicit = Path(tmp) / "implicit.zip"
        with zipfile.ZipFile(implicit, "w") as z:
            z.writestr("bin/app.exe", exe.replace(b"helper.dll\0", b"helper" + bytes(5)))
            z.write("helper.dll", "bin/helper.dll")
        p = subprocess.run([sys.argv[1], "test.ndb", sys.argv[2], implicit],
                           capture_output=True, text=True)
        result = json.loads(p.stdout)["correlation"]
        assert result["complete"] and result["matches"][0]["key"] == "helper.dll"
