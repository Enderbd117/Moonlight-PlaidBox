"""Build the PlaidBox client, optionally sign a local archive and stage a repo."""
from pathlib import Path
import argparse, os, subprocess as sp, sys, urllib.parse

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT/'apps/moonlight.stream'
SRC = ROOT/'src/companion'
PY = [sys.executable,'-B','-X','utf8']
GO = os.environ.get('GO','go')
SDK = ROOT/'sdk/tesla_app_sdk.py'

def run(cmd, cwd=ROOT, env=None):
    sp.run(cmd, cwd=cwd, env=env, check=True)

if __name__ == '__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--fetch',action='store_true',help='obtain hash-pinned development headers and import libraries')
    ap.add_argument('--test',action='store_true',help='run Go and Node checks')
    ap.add_argument('--audit',action='store_true',help='run the ABI audit with pyelftools and iced-x86')
    ap.add_argument('--key',type=Path,help='developer P-256 key kept outside the project')
    ap.add_argument('--pub',type=Path)
    ap.add_argument('--out',type=Path,default=ROOT/'dist')
    ap.add_argument('--repo-base',help='optional HTTPS base URL for staging an unpublished static repository')
    args=ap.parse_args()
    if bool(args.key)!=bool(args.pub):
        ap.error('--key and --pub must be passed together')
    if args.key:
        args.key=args.key.resolve(strict=True)
        args.pub=args.pub.resolve(strict=True)
        if args.key==args.pub or args.key.is_relative_to(ROOT) or args.key.is_relative_to(args.out.resolve()):
            ap.error('Keep the signing key outside this source tree and the output directory')
    if args.repo_base:
        u=urllib.parse.urlsplit(args.repo_base)
        if not args.key or u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:
            ap.error('Provide a public HTTPS base URL without query, credentials or fragment and a signing key')
    if args.fetch:
        run([*PY, ROOT/'scripts/fetch_sysroot.py'])
    if args.test:
        env=dict(os.environ,CGO_ENABLED='0',GOFLAGS='-buildvcs=false')
        env.pop('GOOS',None)
        env.pop('GOARCH',None)
        env.pop('ML_QEMU_FIXTURE',None)
        run([GO,'test','-mod=vendor','-count=1','./...'], SRC,env)
        run([GO,'vet','-mod=vendor','./...'], SRC,env)
        for file in (APP/'http').glob('*.js'):
            run(['node','--check',file])
        run(['node','--test',*sorted((ROOT/'tests').glob('*.test.js'))])
    run([*PY, ROOT/'scripts/build_core.py'])
    env=dict(os.environ,GOOS='linux',GOARCH='amd64',GOAMD64='v1',CGO_ENABLED='0',
             GOFLAGS='-buildvcs=false',GOTOOLCHAIN='local')
    run([GO,'build','-mod=vendor','-trimpath','-ldflags=-s -w -buildid=','-o',APP/'bin/moonlightd','.'],SRC,env)
    if args.audit:
        run([*PY,ROOT/'scripts/audit_abi.py'])
    if args.key:
        out=args.out.resolve()
        run([*PY, ROOT/'scripts/pack.py','--key',args.key,'--pub',args.pub,'--out',out])
        if args.repo_base:
            import json
            ver=json.loads((APP/'tpkg.json').read_text('utf-8'))['version']
            run([*PY,SDK,'repo-build','-o',out/'repo','--repo-id','moonlight.mcu',
                '--repo-name','Moonlight MCU','--base-url',args.repo_base,'--sign-key',args.key,
                out/f'moonlight.stream-{ver}.tpkg.tar.gz'])
