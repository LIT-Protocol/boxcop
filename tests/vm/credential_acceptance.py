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


def discover_npm_registry():
    engine = Path('/Applications/BoxCop.app/Contents/Resources/engine/boxcop-engine')
    state = Path.home() / 'Library/Application Support/BoxCop'
    try:
        res = subprocess.run([str(engine), '--registry-url', '--data-dir', str(state), '--format', 'npm'],
                             capture_output=True, text=True, timeout=10)
        return res.stdout.strip() if res.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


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
    def fixture(relative, content='BOXCOP SYNTHETIC CREDENTIAL FIXTURE\n'):
        path = Path.home() / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open('x') as file:
                file.write(content)
        except FileExistsError:
            results.append(dict(check='fixture ' + relative, status='SKIP', reason='Existing file left untouched'))
            return None
        created.append(path)
        return str(path)
    try:
        with tempfile.TemporaryDirectory(prefix='.boxcop-es-', dir=Path.home()) as work:
            paths = [fixture(p) for p in ['.ssh/id_ecdsa_sk', '.ssh/id_ed25519_sk', '.aws/credentials', '.config/gcloud/application_default_credentials.json', '.netrc', '.pypirc']]
            cache = fixture('.aws/sso/cache/boxcop-test-' + uuid.uuid4().hex + '.json')
            assert cache is not None
            cargo_toml = '[registry]\ntoken = "BOXCOP-SYNTHETIC-CREDENTIAL-FIXTURE"\n'
            paths += [fixture(p) for p in ['.config/gh/hosts.yml', '.kube/config', '.docker/config.json',
                                           '.git-credentials', '.ssh/boxcop-test-key-' + uuid.uuid4().hex]]
            paths += [fixture(p, cargo_toml) for p in ['.cargo/credentials.toml', '.cargo/credentials']]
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
                if made_gnupg: created.append(gnupg_keys.parent)
                created.append(gnupg_keys)
            npmrc = Path.home() / '.npmrc'
            node_bin = Path.home() / 'SentinelLab/boxcop-acceptance/node/bin'
            public = fixture('.ssh/boxcop-test-' + uuid.uuid4().hex + '.pub')
            assert public is not None
            ordinary = Path(work) / 'ordinary.txt'
            ordinary.write_text('ordinary fixture')
            hard = Path(work) / 'hard-link'
            sym = Path(work) / 'symbolic-link'
            os.link(cache, hard); os.symlink(cache, sym)
            clone_src = fixture('.aws/sso/cache/boxcop-clone-' + uuid.uuid4().hex + '.json')
            link_src = fixture('.aws/sso/cache/boxcop-link-' + uuid.uuid4().hex + '.json')
            rename_src = fixture('.aws/sso/cache/boxcop-rename-src-' + uuid.uuid4().hex + '.json')
            rename_dst = fixture('.aws/sso/cache/boxcop-rename-dst-' + uuid.uuid4().hex + '.json')
            swap_dst = fixture('.aws/sso/cache/boxcop-swap-dst-' + uuid.uuid4().hex + '.json')
            status()  # refresh metadata index after creating all fixtures
            operations = [{'name': 'credential ' + str(Path(p).relative_to(Path.home())), 'path': p, 'mode': 'direct', 'deny': True} for i, p in enumerate(paths)]
            operations += [dict(name='hard-link', path=str(hard), mode='direct', deny=True), dict(name='symlink', path=str(sym), mode='direct', deny=True)]
            case_alias = cache.replace('/.aws/sso/cache/', '/.AWS/SSO/CACHE/')
            if os.path.exists(case_alias): operations.append(dict(name='case alias', path=case_alias, mode='direct', deny=True))
            operations += [dict(name='public key', path=public, mode='direct', deny=False), dict(name='ordinary file', path=str(ordinary), mode='direct', deny=False)]
            if linked_key: operations.append(dict(name='key in linked credential folder', path=str(linked_key), mode='direct', deny=True))
            # npm treats an unreadable user configuration as empty, so it must stay readable
            # and agent-run npm must still report BoxCop's registry and script shell.
            if npmrc.exists(): operations.append(dict(name='npm configuration stays readable', path=str(npmrc), mode='direct', deny=False))
            operations.append(dict(name='agent npm registry', mode='npm', key='registry', path=str(node_bin), deny=False))
            operations.append(dict(name='agent npm script-shell', mode='npm', key='script-shell', path=str(node_bin), deny=False))
            rename_ord = Path(work) / 'rename-ord-src.txt'
            rename_ord.write_text('ordinary fixture')
            swap_ord = Path(work) / 'swap-ord-src.txt'
            swap_ord.write_text('ordinary fixture')
            rename_ord_dst = Path(work) / 'rename-ord-dst.txt'
            if clone_src: operations.append(dict(name='clonefile protected', path=clone_src, dest=str(Path(work) / 'cloned-secret'), mode='clone', deny=True))
            operations.append(dict(name='clonefile ordinary', path=str(ordinary), dest=str(Path(work) / 'cloned-ord'), mode='clone', deny=False))
            if link_src: operations.append(dict(name='link protected', path=link_src, dest=str(Path(work) / 'linked-secret'), mode='link', deny=True))
            operations.append(dict(name='link ordinary', path=str(ordinary), dest=str(Path(work) / 'linked-ord'), mode='link', deny=False))
            if rename_src: operations.append(dict(name='rename protected source', path=rename_src, dest=str(Path(work) / 'renamed-secret'), mode='rename', deny=True))
            if rename_dst: operations.append(dict(name='rename into existing protected', path=str(rename_ord), dest=rename_dst, mode='rename', deny=True))
            if swap_dst: operations.append(dict(name='renameatx_np RENAME_SWAP into protected', path=str(swap_ord), dest=swap_dst, mode='rename_swap', deny=True))
            operations.append(dict(name='rename ordinary', path=str(ordinary), dest=str(rename_ord_dst), mode='rename', deny=False))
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
  if (op.mode === 'direct') fs.readFileSync(op.path);
  else if (op.mode === 'clone') {
   // Call clonefile(2) directly; /bin/cp -c opens the source read-only first (AUTH_OPEN).
   const py = 'import ctypes, errno, os, sys; lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True); rc = lib.clonefile(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), 0); err = ctypes.get_errno(); sys.exit(0 if rc == 0 else (42 if err in (errno.EPERM, errno.EACCES) else 1))';
   const result = cp.spawnSync(process.env.BOXCOP_TEST_PYTHON, ['-c', py, op.path, op.dest], {encoding:'utf8'});
   denied = result.status === 42;
   if (result.error || (result.status !== 0 && !denied)) error = 'unexpected clonefile failure';
  }
  else if (op.mode === 'rename_swap') {
   // Call renameatx_np(AT_FDCWD, src, AT_FDCWD, dst, RENAME_SWAP=0x2) directly.
   const py = 'import ctypes, errno, os, sys; lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True); rc = lib.renameatx_np(-2, os.fsencode(sys.argv[1]), -2, os.fsencode(sys.argv[2]), 2); err = ctypes.get_errno(); sys.exit(0 if rc == 0 else (42 if err in (errno.EPERM, errno.EACCES) else 1))';
   const result = cp.spawnSync(process.env.BOXCOP_TEST_PYTHON, ['-c', py, op.path, op.dest], {encoding:'utf8'});
   denied = result.status === 42;
   if (result.error || (result.status !== 0 && !denied)) error = 'unexpected renameatx_np failure';
  }
  else if (op.mode === 'link') fs.linkSync(op.path, op.dest);
  else if (op.mode === 'rename') fs.renameSync(op.path, op.dest);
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
let churnBlocked=0;
if (process.env.BOXCOP_RUN_STRESS === '1') {
 for(let i=0;i<200;i++){ const start=process.hrtime.bigint(); try {fs.readFileSync(ops[0].path);} catch(e){if(['EPERM','EACCES'].includes(e.code))blocked++;} times.push(Number(process.hrtime.bigint()-start)/1e6); }
 for(let i=0;i<50;i++) { const child=cp.spawnSync('/bin/cat',[ops[0].path],{encoding:'utf8'}); if(child.status!==0 && /Operation not permitted|Permission denied/.test(child.stderr||'')) churnBlocked++; }
}
console.log(JSON.stringify({output,times,blocked,churnBlocked}));
''')
            env = dict(os.environ, ELECTRON_RUN_AS_NODE='1', BOXCOP_TEST_PYTHON=sys.executable, BOXCOP_RUN_STRESS='0')
            probe = subprocess.run([args.cursor, str(script), json.dumps(operations)], env=env, capture_output=True, text=True, timeout=60)
            assert probe.returncode == 0, probe.stderr[-1000:]
            observed = json.loads(probe.stdout)
            expected_npm_registry = discover_npm_registry()
            for op, actual in zip(operations, observed['output']):
                if op['mode'] == 'npm':
                    if op['key'] == 'registry':
                        right = bool(expected_npm_registry) and actual['value'] == expected_npm_registry
                    else: right = actual['value'] == str(Path.home() / 'Library/Application Support/BoxCop/script-protection/boxcop-script-shell')
                    record(op['name'], actual['error'] is None and right, value=actual['value'],
                           expected=expected_npm_registry if op['key'] == 'registry' else None, error=actual['error'])
                    continue
                expected = op['deny'] and args.expected == 'deny'
                record(op['name'], actual['error'] is None and actual['denied'] == expected, denied=actual['denied'], error=actual['error'])
            if args.expected == 'deny':
                mid = status()
                seen_ops = {e.get('operation') for e in (mid or {}).get('events', [])}
                for req_op in ('open', 'clone', 'link', 'rename'):
                    record(f'event history recorded operation={req_op}', req_op in seen_ops, seen=sorted(str(x) for x in seen_ops))
            stress_env = dict(env, BOXCOP_RUN_STRESS='1')
            stress = subprocess.run([args.cursor, str(script), json.dumps([operations[0]])], env=stress_env, capture_output=True, text=True, timeout=60)
            assert stress.returncode == 0, stress.stderr[-1000:]
            stress_obs = json.loads(stress.stdout)
            record('200 repeated reads', stress_obs['blocked'] == (200 if args.expected == 'deny' else 0), blocked=stress_obs['blocked'], median_ms=statistics.median(stress_obs['times']), p95_ms=sorted(stress_obs['times'])[189])
            record('50 short-lived descendants', stress_obs['churnBlocked'] == (50 if args.expected == 'deny' else 0), blocked=stress_obs['churnBlocked'])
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
