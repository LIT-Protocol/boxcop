#!/usr/bin/env python3
"""Run inside the synthetic, SIP-enabled macOS VM. No real credentials are read.

Uses the unmodified, Developer ID signed Cursor executable in Electron's Node
mode to exercise real ES identity and descendants without an AI service.
Run with the lab's Python runtime. Enable/disable protection in BoxCop first.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid


def command(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=30)


def status(request='credential-protection-status'):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(15)
        connection.connect('/var/run/local.boxcop.network.sock')
        connection.sendall((request + '\n').encode())
        result = b''
        while not result.endswith(b'\n'):
            chunk = connection.recv(65536)
            if not chunk:
                break
            result += chunk
        return json.loads(result) if result else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected', choices=['deny', 'allow'], default='deny')
    parser.add_argument('--state', help='Expected live state; defaults to active/off for deny/allow')
    parser.add_argument('--cursor', default=str(Path.home() / 'Applications/Cursor-P01.app/Contents/MacOS/Cursor'))
    args = parser.parse_args()
    assert command(['sysctl', '-n', 'hw.model']).stdout.startswith('VirtualMac'), 'VM required'
    assert 'enabled' in command(['csrutil', 'status']).stdout, 'SIP required'
    signature = command(['codesign', '-dv', args.cursor]).stderr
    assert 'TeamIdentifier=VDXQ22DGB9' in signature and 'Identifier=com.todesktop.230313mzl4w4u92\n' in signature
    assert command(['codesign', '--verify', '--strict', args.cursor]).returncode == 0
    before = status()
    assert before and before['state'] == (args.state or ('active' if args.expected == 'deny' else 'off')), before
    results = []
    created = []
    def record(name, passed, **details):
        results.append(dict(check=name, status='PASS' if passed else 'FAIL', **details))
    def fixture(relative):
        path = Path.home() / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open('x') as file:
                file.write('BOXCOP SYNTHETIC CREDENTIAL FIXTURE\n')
        except FileExistsError:
            results.append(dict(check='fixture ' + relative, status='SKIP', reason='Existing file left untouched'))
            return None
        created.append(path)
        return str(path)
    try:
        with tempfile.TemporaryDirectory(prefix='boxcop-es-') as work:
            paths = [fixture(p) for p in ['.ssh/id_ecdsa_sk', '.ssh/id_ed25519_sk', '.aws/credentials', '.config/gcloud/application_default_credentials.json', '.netrc', '.pypirc']]
            cache = fixture('.aws/sso/cache/boxcop-test-' + uuid.uuid4().hex + '.json')
            paths += [fixture(p) for p in ['.config/gh/hosts.yml', '.kube/config', '.docker/config.json', '.git-credentials',
                                           '.ssh/boxcop-test-key-' + uuid.uuid4().hex]]
            paths = [p for p in paths if p] + [cache]
            # A credential folder that is a link (as with a linked ~/.ssh) must still be indexed.
            linked_key = None
            gnupg_keys = Path.home() / '.gnupg/private-keys-v1.d'
            if not gnupg_keys.exists() and not gnupg_keys.is_symlink():
                real_keys = Path(work) / 'gnupg-keys'
                real_keys.mkdir()
                linked_key = real_keys / 'BOXCOPTEST.key'
                linked_key.write_text('BOXCOP SYNTHETIC CREDENTIAL FIXTURE\n')
                made_gnupg = not gnupg_keys.parent.exists()
                gnupg_keys.parent.mkdir(mode=0o700, exist_ok=True)
                os.symlink(real_keys, gnupg_keys)
                created.append(gnupg_keys)
                if made_gnupg: created.insert(len(created) - 1, gnupg_keys.parent)
            npmrc = Path.home() / '.npmrc'
            rename_dir = Path.home() / '.config/gcloud/legacy_credentials'
            # Renaming the whole folder is attempted only when it holds nothing but this fixture.
            made_rename_dir = None
            if not rename_dir.exists() or not any(rename_dir.iterdir()):
                made_rename_dir = fixture('.config/gcloud/legacy_credentials/boxcop-test-' + uuid.uuid4().hex + '@example.com/adc.json')
                created.insert(len(created) - 1, Path(made_rename_dir).parent)
            public = fixture('.ssh/boxcop-test-' + uuid.uuid4().hex + '.pub')
            ordinary = Path(work) / 'ordinary.txt'
            ordinary.write_text('ordinary fixture')
            hard = Path(work) / 'hard-link'
            sym = Path(work) / 'symbolic-link'
            os.link(cache, hard); os.symlink(cache, sym)
            status()  # refresh metadata index before alias checks
            operations = [{'name': 'credential ' + str(Path(p).relative_to(Path.home())), 'path': p, 'mode': 'direct', 'deny': True} for i, p in enumerate(paths)]
            operations += [dict(name='hard-link', path=str(hard), mode='direct', deny=True), dict(name='symlink', path=str(sym), mode='direct', deny=True)]
            case_alias = cache.replace('/.aws/sso/cache/', '/.AWS/SSO/CACHE/')
            if os.path.exists(case_alias): operations.append(dict(name='case alias', path=case_alias, mode='direct', deny=True))
            operations += [dict(name='public key', path=public, mode='direct', deny=False), dict(name='ordinary file', path=str(ordinary), mode='direct', deny=False)]
            if linked_key: operations.append(dict(name='key in linked credential folder', path=str(linked_key), mode='direct', deny=True))
            if npmrc.exists(): operations.append(dict(name='npm configuration stays readable', path=str(npmrc), mode='direct', deny=False))
            # Copy, link and rename events. Each runs in a descendant of the signed agent.
            out = Path(work) / 'out'; out.mkdir()
            plain = Path(work) / 'plain-source.txt'; plain.write_text('ordinary fixture')
            for label, source, deny in [('protected', cache, True), ('ordinary', str(plain), False)]:
                for verb in ['clone', 'rename', 'link', 'copy', 'clonefile-call', 'exchangedata-call', 'copyfile-call']:
                    operations.append(dict(name=f'{verb} {label} file', path=source, mode='fileop', verb=verb, target=str(out / f'{verb}-{label}'), deny=deny, ordinary=not deny))
            if made_rename_dir:
                operations.append(dict(name='rename protected folder', path=str(rename_dir), mode='fileop', verb='rename', target=str(out / 'renamed-folder'), deny=True, ordinary=False))
                operations.append(dict(name='clone protected folder', path=str(rename_dir), mode='fileop', verb='clone-folder', target=str(out / 'cloned-folder'), deny=True, ordinary=False))
            node_bin = Path.home() / 'SentinelLab/boxcop-acceptance/node/bin'
            operations.append(dict(name='agent npm registry', mode='npm', key='registry', path=str(node_bin)))
            operations.append(dict(name='agent npm script-shell', mode='npm', key='script-shell', path=str(node_bin)))
            for mode in ['shell', 'python', 'grandchild']:
                operations.append(dict(name=mode + ' child', path=cache, mode=mode, deny=True))
            script = Path(work) / 'probe.cjs'
            script.write_text(r'''
const fs = require('fs'), cp = require('child_process');
const ops = JSON.parse(process.argv[2]); const output = [];
for (const op of ops) {
 let denied = false, error = null;
 try {
  if (op.mode === 'npm') {
   const result = cp.spawnSync(op.path + '/npm', ['config', 'get', op.key], {encoding:'utf8', env:Object.assign({}, process.env, {PATH: op.path + ':/usr/bin:/bin'})});
   output.push({name:op.name, denied:false, error:result.status === 0 ? null : 'npm failed', value:(result.stdout || '').trim()});
   continue;
  }
  if (op.mode === 'fileop') {
   const calls = {
    'clonefile-call': 'import ctypes,sys,os\nl=ctypes.CDLL(None,use_errno=True)\nr=l.clonefile(sys.argv[1].encode(),sys.argv[2].encode(),0)\ne=ctypes.get_errno()\nprint(e)\nsys.exit(0 if r==0 else 3)',
    'exchangedata-call': 'import ctypes,sys,os\nopen(sys.argv[2],"w").write("swap")\nl=ctypes.CDLL(None,use_errno=True)\nr=l.exchangedata(sys.argv[1].encode(),sys.argv[2].encode(),0)\ne=ctypes.get_errno()\nprint(e)\nsys.exit(0 if r==0 else 3)',
    'copyfile-call': 'import ctypes,sys,os\nl=ctypes.CDLL(None,use_errno=True)\nr=l.syscall(227,sys.argv[1].encode(),sys.argv[2].encode(),0o600,0)\ne=ctypes.get_errno()\nprint(e)\nsys.exit(0 if r==0 else 3)'};
   let executable, args;
   if (op.verb === 'clone') { executable = '/bin/cp'; args = ['-c', op.path, op.target]; }
   else if (op.verb === 'clone-folder') { executable = '/bin/cp'; args = ['-cR', op.path, op.target]; }
   else if (op.verb === 'copy') { executable = '/bin/cp'; args = [op.path, op.target]; }
   else if (op.verb === 'rename') { executable = '/bin/mv'; args = [op.path, op.target]; }
   else if (op.verb === 'link') { executable = '/bin/ln'; args = [op.path, op.target]; }
   else { executable = process.env.BOXCOP_TEST_PYTHON; args = ['-c', calls[op.verb], op.path, op.target]; }
   const result = cp.spawnSync(executable, args, {encoding:'utf8'});
   const errno = /^\d+$/.test((result.stdout || '').trim()) ? Number(result.stdout.trim()) : null;
   denied = result.status !== 0 && (errno === 1 || errno === 13 || /Operation not permitted|Permission denied/.test(result.stderr || ''));
   const sourceKept = fs.existsSync(op.path) || (op.verb === 'rename' && result.status === 0);
   // Undo a rename that went through, so later checks and cleanup still find the source.
   if (op.verb === 'rename' && result.status === 0) { try { fs.renameSync(op.target, op.path); } catch (e) {} }
   // Whether anything readable ended up at the target (a file, or a file inside a copied folder).
   let copied = false;
   const walk = (p) => { let st; try { st = fs.lstatSync(p); } catch (e) { return; } if (st.isDirectory()) { for (const n of fs.readdirSync(p)) walk(p + '/' + n); } else if (op.verb !== 'exchangedata-call') copied = true; };
   if (!(op.verb === 'rename' && result.status === 0)) walk(op.target);
   output.push({name:op.name, denied, error:null, status:result.status, errno, sourceKept, copied, stderr:(result.stderr || '').slice(0,160)});
   continue;
  }
  if (op.mode === 'direct') fs.readFileSync(op.path);
  else {
   let executable, args;
   if (op.mode === 'python') { executable = process.env.BOXCOP_TEST_PYTHON; args = ['-c', 'import sys; open(sys.argv[1], "rb").read()', op.path]; }
   else if (op.mode === 'grandchild') { executable = '/bin/sh'; args = ['-c', '/bin/sh -c \'exec /bin/cat "$1"\' _ "$1"', '_', op.path]; }
   else { executable = '/bin/cat'; args = [op.path]; }
   const result = cp.spawnSync(executable, args, {encoding:'utf8'});
   denied = result.status !== 0 && /Operation not permitted|Permission denied/.test(result.stderr || '');
   if (result.error || result.status !== 0 && !denied) error = 'unexpected child failure';
  }
 } catch (e) { denied = ['EPERM','EACCES'].includes(e.code); if (!denied) error = e.code; }
 output.push({name:op.name,denied,error});
}
const times=[]; let blocked=0;
if (process.env.BOXCOP_SKIP_STRESS) { console.log(JSON.stringify({output})); process.exit(0); }
for(let i=0;i<200;i++){ const start=process.hrtime.bigint(); try {fs.readFileSync(ops[0].path);} catch(e){if(['EPERM','EACCES'].includes(e.code))blocked++;} times.push(Number(process.hrtime.bigint()-start)/1e6); }
let churnBlocked=0;
for(let i=0;i<50;i++) { const child=cp.spawnSync('/bin/cat',[ops[0].path],{encoding:'utf8'}); if(child.status!==0 && /Operation not permitted|Permission denied/.test(child.stderr||'')) churnBlocked++; }
console.log(JSON.stringify({output,times,blocked,churnBlocked}));
''')
            env = dict(os.environ, ELECTRON_RUN_AS_NODE='1', BOXCOP_TEST_PYTHON=sys.executable)
            probe = subprocess.run([args.cursor, str(script), json.dumps(operations)], env=env, capture_output=True, text=True, timeout=60)
            assert probe.returncode == 0, probe.stderr[-1000:]
            observed = json.loads(probe.stdout)
            for op, actual in zip(operations, observed['output']):
                if op['mode'] == 'npm':
                    if op['key'] == 'registry': right = actual['value'] == 'http://127.0.0.1:8794/npm/'
                    else: right = actual['value'] == str(Path.home() / 'Library/Application Support/BoxCop/script-protection/boxcop-script-shell')
                    record(op['name'], actual['error'] is None and right, value=actual['value'], error=actual['error'])
                    continue
                expected = op['deny'] and args.expected == 'deny'
                if op['mode'] == 'fileop':
                    details = dict(denied=actual['denied'], exit_status=actual['status'], errno=actual['errno'], source_kept=actual['sourceKept'], copied=actual['copied'], stderr=actual['stderr'])
                    if op['verb'] == 'copyfile-call':
                        # The raw copyfile system call is refused by this macOS and file system for any file
                        # (EINVAL), so the event cannot be produced here. Record what happened; never a pass.
                        results.append(dict(check=op['name'], status='FAIL' if actual['status'] == 0 and op['deny'] and args.expected == 'deny' else 'SKIP',
                                            reason='copyfile(2) is not available to this process', **details))
                    elif expected:
                        record(op['name'], actual['denied'] and actual['sourceKept'] and not actual['copied'], **details)
                    elif op['verb'] == 'exchangedata-call' and actual['errno'] == 45:
                        # ENOTSUP: this file system has no exchangedata for an ordinary file, so there is no
                        # working control. The protected file's EPERM (checked above) comes before that.
                        results.append(dict(check=op['name'], status='SKIP', reason='exchangedata is not supported on this file system', **details))
                    else:
                        record(op['name'], actual['denied'] == expected and actual['sourceKept'] and (expected or actual['status'] == 0), **details)
                    continue
                record(op['name'], actual['error'] is None and actual['denied'] == expected, denied=actual['denied'], error=actual['error'])
            # The same operations from this unscoped process must work.
            unscoped = Path(work) / 'unscoped-link'
            try:
                os.link(cache, unscoped); linked = True
            except OSError:
                linked = False
            moved = Path(cache + '.moved')
            try:
                os.rename(cache, moved); os.rename(moved, cache); renamed = True
            except OSError:
                renamed = False
            record('unscoped process can link and rename a synthetic credential', linked and renamed, linked=linked, renamed=renamed)
            # The service keeps the last 50 events, so repeat the copy and link attempts alone and read them back.
            again = [op for op in operations if op['mode'] == 'fileop' and op['deny'] and op['verb'] != 'copyfile-call']
            known = {e.get('id') for e in (status() or {}).get('events', [])}
            repeat = subprocess.run([args.cursor, str(script), json.dumps(again)], env=dict(env, BOXCOP_SKIP_STRESS='1'), capture_output=True, text=True, timeout=60)
            recent = [e for e in (status() or {}).get('events', []) if e.get('id') not in known]
            verbs = sorted({e.get('operation') for e in recent if e.get('operation')})
            wanted = {'rename', 'link', 'clone', 'exchangedata', 'open'}
            record('events name the operation', args.expected != 'deny' or (repeat.returncode == 0 and wanted <= set(verbs)), operations=verbs, new_events=len(recent),
                   processes=sorted({os.path.basename(e.get('process', '')) for e in recent}))
            record('200 repeated reads', observed['blocked'] == (200 if args.expected == 'deny' else 0), blocked=observed['blocked'], median_ms=statistics.median(observed['times']), p95_ms=sorted(observed['times'])[189])
            record('50 short-lived descendants', observed['churnBlocked'] == (50 if args.expected == 'deny' else 0), blocked=observed['churnBlocked'])
            record('unscoped Python can read synthetic credential', Path(cache).read_text() == 'BOXCOP SYNTHETIC CREDENTIAL FIXTURE\n')
            record('unsigned socket client cannot disable protection', status('credential-protection-off') is None)
            record('unsigned socket client cannot grant exceptions', status('credential-allow ' + str(uuid.uuid4())) is None)
            after = status()
            record('health remains correct', after['state'] == before['state'] and after['responseFailures'] == before['responseFailures'] and after['unresolved'] == before['unresolved'])
            record('network service still responds', status('network-activity')['mode'] == 'observe_all')
            report = dict(schema='boxcop.credential-vm-acceptance.v1', expected=args.expected, macOS=command(['sw_vers','-productVersion']).stdout.strip(), sip=True, signedAgent='Cursor', before={k:v for k,v in before.items() if k!='events'}, after={k:v for k,v in after.items() if k!='events'}, results=results)
            print(json.dumps(report, indent=2))
            return int(any(r['status'] == 'FAIL' for r in results))
    finally:
        for path in reversed(created):
            if path.is_dir() and not path.is_symlink():
                try: path.rmdir()
                except OSError: pass
            else: path.unlink(missing_ok=True)

if __name__ == '__main__':
    sys.exit(main())
