"""Build a source-only archive. Never include VM data, credentials or a developer toolchain."""
import hashlib, json, sys, zipfile
from pathlib import Path

root=Path(__file__).resolve().parents[1]
name='moonlight.stream'
app=root/'apps'/name
ver=json.loads((app/'tpkg.json').read_text('utf-8'))['version']
release='Moonlight-'+ver+'-source'
top=('LICENSE','README.md','.gitignore','.gitattributes')
dirs=('docs','src','vendor','scripts','sdk','tests','apps/'+name)
def selected():
    entries=[]
    for p in [root/s for s in top]+[p for d in dirs for p in (root/d).rglob('*')]:
        if p.is_symlink() or p.resolve()!=p:
            raise ValueError('no links: '+str(p))
        if p.is_dir() or '__pycache__' in p.parts or '.git' in p.parts or p.is_relative_to(app/'bin'):
            continue
        if not p.is_file():
            raise ValueError('missing source '+str(p))
        if p.suffix.lower() in {'.key','.pem','.pfx','.p12','.exe','.dll','.so','.o','.log','.pyc','.qcow2','.img','.deb','.zip','.tgz','.gz'}:
            raise ValueError('file outside the source set: '+p.name)
        if p.name=='diagnostics.json' or (p.name.startswith('pc-') and p.suffix=='.json'):
            raise ValueError('client data not allowed')
        entries.append(p)
    return sorted(entries, key=lambda p:p.relative_to(root).as_posix())

def bundle(out):
    out.mkdir(parents=True,exist_ok=True)
    dest=out/(release+'.zip')
    paths=selected()
    with zipfile.ZipFile(dest,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in paths:
            sub=p.relative_to(root).as_posix()
            data=p.read_bytes()
            if data.startswith((b'MZ',b'\x7fELF',b'-----BEGIN PRIVATE' + b' KEY-----',b'-----BEGIN EC PRIVATE' + b' KEY-----')):
                raise ValueError('not source: '+sub)
            mode=0o755 if p.name in {'run','config'} else 0o644
            i=zipfile.ZipInfo(release+'/'+sub,(2026,12,28,0,0,0))
            i.create_system=3
            i.external_attr=(0o100000|mode)<<16
            z.writestr(i,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(dest) as z:
        if z.testzip() or len(z.namelist())!=len(paths):
            raise ValueError('archive verification failed')
    print(dest.name,len(paths),'files',hashlib.sha256(dest.read_bytes()).hexdigest())

if __name__=='__main__':
    bundle(Path(sys.argv[1]) if len(sys.argv)>1 else root/'dist')
