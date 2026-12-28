"""Generate benign PE fixtures, never execute the PE files."""
import io, pathlib, subprocess, zipfile, sys
D=pathlib.Path(sys.argv[1])
D.mkdir(exist_ok=True,parents=True)
def build(source,*opts):
    subprocess.run(["x86_64-w64-mingw32-gcc","-s","-x","c","-","-x","none",*opts],cwd=D,input=source.encode(),check=True)
build("__declspec(dllexport) int example(void){return 7;}","-shared","-o","helper.dll","-Wl,--out-implib,libhelper.a")
build("__declspec(dllimport) int example(void);int main(void){return example();}","libhelper.a","-o","app.exe")
def archive(*members):
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED) as z:
        for k,v in members:z.writestr(k,v)
    return b.getvalue()
a=("Bin/App.exe",(D/"app.exe").read_bytes())
b=("bin/HELPER.DLL",(D/"helper.dll").read_bytes())
deep=archive(a,b)
for i in range(23):
    deep=archive(("layer.zip",deep))
alt=bytearray(b[1])
offset=int.from_bytes(alt[60:64],"little")+4
alt[offset:offset+2]=(0xaa64).to_bytes(2,"little")
for name,items in {
 "wrongmachine":[a,(b[0],bytes(alt))],
 "longdir":[a,("x"*280+"/helper.dll",b[1])],
 "ambiguous":[a,("../bin/helper.dll",b[1])],
 "deep":[("layer.zip",deep)],
 "backslash":[a,("Bin\\Helper.DLL",b[1])],
 "notdll":[a,(b[0],a[1])],
 "pair":[a,b],"reverse":[b,a],"nested":[("level.zip",archive(("inner.zip",archive(b,a))))],
 "cross":[("first.zip",archive(a)),("second.zip",archive(b))],
 "parent":[a,("inner.zip",archive(b))],"otherdir":[a,("other/helper.dll",b[1])],
 "renamed":[a,("bin/other.dll",b[1])],"exe":[a],"dll":[b],
 "fake":[a,(b[0],b"just text")],"invalid":[a,(b[0],b"MZtruncated")],
 "duplicates":[("a.zip",archive(a,b)),("b.zip",archive(a,b))],
 "both":[a,b,("marker.txt",b"ARGON_BENIGN_SCAN_MARKER")],
 "marker":[("marker.txt",b"ARGON_BENIGN_SCAN_MARKER")]
}.items():(D/(name+".zip")).write_bytes(archive(*items))
(D/"test.ndb").write_text("Test.Marker:0:*:"+b"ARGON_BENIGN_SCAN_MARKER".hex()+"\n")
