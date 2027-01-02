"""Run the original PlaidBox SDK. Restore Linux modes on Windows, then audit the actual archive."""
from pathlib import Path
import argparse,base64,gzip,hashlib,io,json,os,shutil,subprocess as sp,sys,tarfile,tempfile
src=Path(__file__).resolve().parents[1]
app=src/'apps/moonlight.stream'
def check(ok,why):
    if not ok:raise RuntimeError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def verify(path,public):
    files={}
    with tarfile.open(path,'r:gz') as tar:
        for f in tar:
            name=f.name
            check(name=='moonlight.stream' or name.startswith('moonlight.stream/'),'single app root')
            check(name.isascii() and '..' not in name.split('/') and '\\' not in name and (f.isfile() or f.isdir()),'unexpected member')
            if f.isdir():continue
            n=name.split('/',1)[1]
            check(n not in files and not n.lower().endswith(('.key','.pem','.pfx','.exe','.log','.squashfs','.img')),'unexpected file '+n)
            check(f.mode==(0o755 if n.startswith('bin/') or n in ('service/run','config') else 0o644),'file mode '+n)
            check(Path(n).name!='diagnostics.json' and not n.endswith('.json.gz'),'local diagnostics')
            files[n]=tar.extractfile(f).read()
    raw=files.pop('tpkg.manifest.json')
    manifest=json.loads(raw)
    sig=base64.b64decode(files.pop('tpkg.manifest.json.sig').strip(),validate=True)
    pub=files.pop('tpkg.pub')
    check(manifest['files_sha256']=={n:digest(v) for n,v in files.items()},'manifest digests')
    check(all(b'-----BEGIN PRIVATE' + b' KEY-----' not in v and b'-----BEGIN RSA PRIVATE' + b' KEY-----' not in v for n,v in files.items() if not n.startswith('bin/')),'private key material')
    meta=json.loads(files['tpkg.json'])
    ident=meta['app_id']
    check(ident==manifest['app_id']=='moonlight.stream' and meta['version']==manifest['version'],'metadata mismatch')
    web=json.loads(files['webapp.json'])[ident]
    check(web.get('allowInDrive') is False and web.get('disableVideoBlocking') is False and meta['runtime']['allow_in_drive'] is False,'park-only flags')
    check(set(n for n in files if n.startswith('bin/'))=={'bin/moonlight-core','bin/moonlightd'},'bin list')
    for n,v in files.items():
        if n.startswith('bin/'):
            check(v[:5]==b'\177ELF\2' and v[18:20]==b'>\0','expected x86_64 ELF')
            check(b'touch-WebApp.moonlight.stream' not in v and b'lab-touch' not in v and b'ML_QEMU_FIXTURE' not in v,'fixture code')
    check(b'data-output="silent"' not in files['http/index.html'] and b'touchAdapter(' not in files['http/app.js'],'simulator assets')
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for n,v in [('pub',pub),('sig',sig),('data',raw)]: (folder/n).write_bytes(v)
        der=sp.check_output(['openssl','pkey','-pubin','-in','pub','-outform','DER'],cwd=folder)
        expected=sp.check_output(['openssl','pkey','-pubin','-in',str(public.resolve()),'-outform','DER'],cwd=folder)
        check(der==expected and digest(der)==manifest['pubkey_sha256'],'signer mismatch')
        sp.run(['openssl','dgst','-sha256','-verify','pub','-signature','sig','data'],cwd=folder,check=True)
    return dict(name=path.name,sha256=digest(path.read_bytes()),size=path.stat().st_size,signer_sha256=digest(der),files=len(files),
                manifests_verified=True,elf_machine='EM_X86_64',fixture_excluded=True)
def pack(key,public,dst):
    dst.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        staging=root/'apps'/app.name
        shutil.copytree(app,staging)
        sp.run([sys.executable,'-I','-B','-X','utf8',str(src/'sdk/tesla_app_sdk.py'),'pack',str(staging),'-o',str(root/'out'),'--sign-key',str(key.resolve())],check=True,stdout=sp.PIPE)
        [packed]=(root/'out').glob('*.tpkg.tar.gz')
        final=root/packed.name
        # The SDK imports NTFS modes on Windows. Change only the tar header
        # metadata; the SDK signature and every signed byte are preserved.
        with tarfile.open(packed,'r:gz') as t,final.open('wb') as sink,gzip.GzipFile(filename='',mode='wb',fileobj=sink,mtime=0,compresslevel=7) as gz,tarfile.open(mode='w|',fileobj=gz,format=tarfile.USTAR_FORMAT) as out:
            for member in t:
                check(member.isfile() or member.isdir(),'no links')
                f=tarfile.TarInfo(member.name)
                f.type=member.type;f.size=member.size;f.uid=f.gid=f.mtime=0
                f.mode=0o755 if f.isdir() or '/bin/' in f.name or f.name.endswith(('/service/run','/config')) else 0o644
                out.addfile(f,t.extractfile(member) if f.isfile() else None)
        report=verify(final,public)
        shutil.copyfile(final,dst/final.name)
        shutil.copyfile(public,dst/'moonlight-dev.pub')
        (dst/'package-verification.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
        print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--key',type=Path)
    p.add_argument('--pub',type=Path,required=True)
    p.add_argument('--out',type=Path,default=src/'dist')
    p.add_argument('--verify',type=Path)
    a=p.parse_args()
    if a.verify:print(json.dumps(verify(a.verify,a.pub),indent=2))
    elif a.key:pack(a.key,a.pub,a.out)
    else:p.error('--key or --verify required')
