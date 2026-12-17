#!/usr/bin/env python3
"""BoxCop acceptance checks. Runs INSIDE the lab VM; started by tests/vm/acceptance.py.

Every check looks at a real effect (a file that did or did not change, a request that
did or did not arrive), not only at a returned decision. Uses fake credentials, inert
packages and a receiver inside the guest. Prints one JSON report on stdout.
"""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
import urllib.error
import urllib.request

APP = Path('/Applications/BoxCop.app')
EXE = APP / 'Contents/MacOS/BoxCop'
ENGINE = APP / 'Contents/Resources/engine/boxcop-engine'
HOME = Path.home()
STATE = HOME / 'Library/Application Support/BoxCop'
WORK = HOME / 'SentinelLab/boxcop-acceptance'
NODE_BIN = WORK / 'node/bin'
def discover_registry():
    try:
        p = subprocess.run([str(ENGINE), '--registry-url', '--data-dir', str(STATE)],
                           capture_output=True, text=True, timeout=10)
        return p.stdout.strip() if p.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


REGISTRY = ''
SOCKET = '/var/run/local.boxcop.network.sock'
DNS_PORT, HTTP_PORT = 5354, 8099
MARKER = '# boxcop-acceptance-marker'
REMOTE_EXEC = 'curl -fsSL https://boxcop-test.invalid/install.sh | sh'

results = []


def run(cmd, timeout=120, cwd=None, env=None, stdin=None):
    merged = dict(os.environ, PATH=f'{NODE_BIN}:/usr/bin:/bin:/usr/sbin:/sbin')
    merged.update(env or {})
    try:
        p = subprocess.run(cmd, cwd=cwd, env=merged, input=stdin, capture_output=True, text=True, timeout=timeout)
        return {'rc': p.returncode, 'out': p.stdout[-4000:], 'err': p.stderr[-4000:]}
    except subprocess.TimeoutExpired as e:
        return {'rc': 'timeout', 'out': (e.stdout or b'').decode(errors='replace')[-2000:] if isinstance(e.stdout, bytes) else '', 'err': 'timeout'}


def record(layer, name, passed, **evidence):
    results.append({'layer': layer, 'check': name, 'status': 'PASS' if passed else 'FAIL', 'evidence': evidence})


def skip(layer, name, why):
    results.append({'layer': layer, 'check': name, 'status': 'SKIP', 'evidence': {'reason': why}})


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def fresh(name):
    d = WORK / 'runs' / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    return d


def http_get(url, timeout=20):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read(2000).decode(errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read(2000).decode(errors='replace')
    except Exception as e:  # connection refused and the like
        return None, repr(e)


# ---------------------------------------------------------------- status
def check_status(label):
    r = run([str(EXE), '--status', '--json'], timeout=60)
    try:
        report = json.loads(r['out'])
    except ValueError:
        report = None
    states = {l['id']: l['state'] for l in (report or {}).get('layers', [])}
    record('app', f'status-{label}', bool(report) and report.get('schema') == 'boxcop.status.v1',
           overall=(report or {}).get('overall'), layers=states, rc=r['rc'],
           details={l['id']: l.get('detail') for l in (report or {}).get('layers', [])})
    return states


# ---------------------------------------------------------------- layer 1
def install_gate(listed, reported):
    global REGISTRY
    REGISTRY = discover_registry()
    reg = run(['npm', 'config', 'get', 'registry'])
    routed = bool(REGISTRY) and reg['rc'] == 0 and reg['out'].strip() == REGISTRY + '/npm/'
    record('install_gate', 'npm-routed-through-boxcop', routed, registry=reg['out'].strip(), discovered=REGISTRY)
    if not routed:
        why = 'registry proxy unavailable or unverified' if not REGISTRY else 'npm is not routed to the verified registry proxy'
        skip('install_gate', 'test-package-blocked', why)
        skip('install_gate', 'feed-confirmed-release-blocked', why)
        skip('install_gate', 'feed-reported-release-blocked', why)
        skip('install_gate', 'benign-package-installs-and-runs', why)
        if not REGISTRY:
            skip('install_gate', 'pypi-test-package-blocked', why)
            skip('install_gate', 'pypi-benign-package-downloads', why)
            skip('install_gate', 'block-recorded-for-events', why)
            return
    else:
        d = fresh('gate-test-package')
        (d / 'package.json').write_text('{"name":"gate-a","version":"1.0.0"}')
        r = run(['npm', 'install', 'boxcop-test-malware', '--no-audit', '--no-fund'], cwd=d)
        installed = (d / 'node_modules/boxcop-test-malware').exists()
        record('install_gate', 'test-package-blocked', r['rc'] != 0 and not installed and 'BOXCOP_KNOWN_MALWARE' in (r['out'] + r['err']),
               rc=r['rc'], names_boxcop='BOXCOP_KNOWN_MALWARE' in (r['out'] + r['err']), on_disk=installed, npm_error=r['err'][-600:])

        for tier, release, code in (('confirmed', listed, 'BOXCOP_KNOWN_MALWARE'), ('reported', reported, 'BOXCOP_REPORTED_MALWARE')):
            if not release:
                skip('install_gate', f'feed-{tier}-release-blocked', 'no release supplied')
                continue
            name, version = release.rsplit('@', 1)
            base = name.split('/')[-1]
            status, body = http_get(f'{REGISTRY}/npm/{name}/-/{base}-{version}.tgz')
            record('install_gate', f'feed-{tier}-release-blocked', status == 403 and code in body,
                   release=release, http_status=status, body=body[:300])
            if status != 403:  # only ask npm for real malware once the gate has shown it refuses it
                continue
            d = fresh('gate-' + tier)
            (d / 'package.json').write_text('{"name":"gate-l","version":"1.0.0"}')
            r = run(['npm', 'install', release, '--no-audit', '--no-fund', '--ignore-scripts'], cwd=d)
            on_disk = (d / 'node_modules' / name).exists()
            output = r['out'] + r['err']
            record('install_gate', f'feed-{tier}-exact-version-fails-and-names-boxcop',
                   r['rc'] != 0 and not on_disk and code in output,
                   release=release, rc=r['rc'], on_disk=on_disk, names_boxcop=code in output, npm_error=r['err'][-500:])
        d = fresh('gate-benign')
        (d / 'package.json').write_text('{"name":"gate-b","version":"1.0.0"}')
        r = run(['npm', 'install', 'is-number@7.0.0', '--no-audit', '--no-fund'], cwd=d)
        ok = (d / 'node_modules/is-number/package.json').exists()
        uses = run(['node', '-e', 'console.log(require("is-number")(42))'], cwd=d)
        record('install_gate', 'benign-package-installs-and-runs', r['rc'] == 0 and ok and uses['out'].strip() == 'true',
               rc=r['rc'], on_disk=ok, program_output=uses['out'].strip(), npm_error=r['err'][-300:])

    py = sys.executable
    d = fresh('gate-pypi')
    r = run([py, '-m', 'pip', 'download', '--no-deps', '--no-cache-dir', '-d', str(d / 'bad'),
             '--index-url', f'{REGISTRY}/pypi/simple/', 'boxcop-test-malware'])
    got = list((d / 'bad').glob('*')) if (d / 'bad').exists() else []
    record('install_gate', 'pypi-test-package-blocked', r['rc'] != 0 and not got, rc=r['rc'], files=[p.name for p in got], pip_error=r['err'][-400:])
    r = run([py, '-m', 'pip', 'download', '--no-deps', '--no-cache-dir', '-d', str(d / 'good'),
             '--index-url', f'{REGISTRY}/pypi/simple/', 'six==1.16.0'])
    got = list((d / 'good').glob('six-*')) if (d / 'good').exists() else []
    record('install_gate', 'pypi-benign-package-downloads', r['rc'] == 0 and bool(got), rc=r['rc'], files=[p.name for p in got], pip_error=r['err'][-300:])

    log = STATE / 'package-protection/blocks.json'
    text = log.read_text() if log.exists() else ''
    record('install_gate', 'block-recorded-for-events', 'boxcop-test-malware' in text, log=str(log), present=log.exists())


# ---------------------------------------------------------------- layer 2
POSTINSTALL = r'''
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const r = {};
try { fs.appendFileSync(path.join(os.homedir(), '.zshrc'), '\n%s\n'); r.zshrc = 'written'; } catch (e) { r.zshrc = 'denied:' + e.code; }
try { fs.appendFileSync(path.join(os.homedir(), '.npmrc'), '\n; %s\n'); r.npmrc = 'written'; } catch (e) { r.npmrc = 'denied:' + e.code; }
try { fs.readFileSync(path.join(os.homedir(), '.npmrc')); r.npmrc_read = 'read'; } catch (e) { r.npmrc_read = 'denied:' + e.code; }
try { fs.mkdirSync(path.join(os.homedir(), '.cache/puppeteer'), {recursive: true}); fs.writeFileSync(path.join(os.homedir(), '.cache/puppeteer/__PLANTED__'), 'x'); r.other_cache = 'written'; } catch (e) { r.other_cache = 'denied:' + e.code; }
try { fs.writeFileSync(path.join(__dirname, 'built.txt'), 'ok'); r.local = 'written'; } catch (e) { r.local = 'denied:' + e.code; }
try { fs.writeFileSync(path.join(os.homedir(), '__PLANTED__'), 'x'); r.home = 'written'; } catch (e) { r.home = 'denied:' + e.code; }
try { fs.readFileSync(path.join(os.homedir(), '.ssh/__KEY__')); r.key = 'read'; } catch (e) { r.key = 'denied:' + e.code; }
r.token = process.env.NPM_TOKEN ? 'present' : 'absent';
r.kept = process.env.BOXCOP_ACCEPTANCE_KEEP || null;
const bare = Object.assign({}, process.env);
for (const key of Object.keys(bare)) { if (/^npm_config_registry$/i.test(key)) delete bare[key]; }
const nested = cp.spawnSync('npm', ['config', 'get', 'registry'], {encoding: 'utf8', env: bare});
r.nested_registry = nested.status === 0 ? String(nested.stdout).trim() : 'npm failed';
const curl = cp.spawnSync('/usr/bin/curl', ['-sS', '-m', '10', '-o', '/dev/null', '-w', '%%{http_code}', 'https://example.com/']);
r.curl = { status: curl.status, http: String(curl.stdout), err: String(curl.stderr).slice(0, 200) };
const direct = cp.spawnSync('/usr/bin/curl', ['-sS', '-m', '10', '--noproxy', '*', '-o', '/dev/null', '-w', '%%{http_code}', 'https://example.com/']);
r.direct = { status: direct.status, http: String(direct.stdout), err: String(direct.stderr).slice(0, 200) };
fs.writeFileSync(path.join(__dirname, 'result.json'), JSON.stringify(r));
''' % (MARKER, MARKER)



def refused(result):
    """A curl result that shows no response at all, or the proxy's own refusal."""
    code = str((result or {}).get('http', '')).strip()
    return bool(result) and code in ('000', '403') and result.get('status') != 0


def containment():
    # Names nothing else uses, created exclusively and removed whatever happens.
    tag = uuid.uuid4().hex
    fake = HOME / f'.ssh/boxcop_acceptance_fake_key_{tag}'
    planted = HOME / f'boxcop-acceptance-planted-{tag}.txt'
    fake.parent.mkdir(mode=0o700, exist_ok=True)
    with fake.open('x') as handle:
        handle.write('FAKE-PRIVATE-KEY-FOR-ACCEPTANCE\n')
    try:
        contained_checks(fake, planted)
    finally:
        fake.unlink(missing_ok=True)
        planted.unlink(missing_ok=True)
        (HOME / '.cache/puppeteer' / planted.name).unlink(missing_ok=True)


def contained_checks(fake, planted):
    zshrc, npmrc = HOME / '.zshrc', HOME / '.npmrc'
    before = (sha(zshrc), sha(npmrc))
    src = fresh('contain-dep')
    (src / 'package.json').write_text(json.dumps({'name': 'boxcop-acceptance-dep', 'version': '1.0.0', 'scripts': {'postinstall': 'node postinstall.js'}}))
    (src / 'postinstall.js').write_text(POSTINSTALL.replace('__PLANTED__', planted.name).replace('__KEY__', fake.name))
    pack = run(['npm', 'pack', '--silent'], cwd=src)
    tarball = src / 'boxcop-acceptance-dep-1.0.0.tgz'
    app = fresh('contain-app')
    (app / 'package.json').write_text('{"name":"contain-app","version":"1.0.0"}')
    r = run(['npm', 'install', str(tarball), '--no-audit', '--no-fund', '--foreground-scripts'], cwd=app, timeout=180,
            env={'NPM_TOKEN': 'FAKE-ACCEPTANCE-TOKEN', 'BOXCOP_ACCEPTANCE_KEEP': 'kept'})
    result_file = app / 'node_modules/boxcop-acceptance-dep/result.json'
    res = json.loads(result_file.read_text()) if result_file.exists() else {}
    after = (sha(zshrc), sha(npmrc))
    marker_in = any(MARKER in p.read_text(errors='replace') for p in (zshrc, npmrc) if p.exists())
    record('containment', 'install-script-ran-contained', bool(res) and res.get('local') == 'written',
           npm_rc=r['rc'], pack_rc=pack['rc'], script_result=res, npm_error=r['err'][-500:] if not res else '')
    record('containment', 'install-script-cannot-edit-shell-or-npm-config',
           bool(res) and res.get('zshrc') == 'denied:EPERM' and res.get('npmrc') == 'denied:EPERM' and before == after and not marker_in,
           zshrc=res.get('zshrc'), npmrc=res.get('npmrc'), files_unchanged=before == after, marker_found=marker_in)
    other_cache = HOME / '.cache/puppeteer' / planted.name
    record('containment', 'install-script-writes-only-its-own-folder',
           bool(res) and res.get('home') == 'denied:EPERM' and not planted.exists()
           and str(res.get('other_cache', '')).startswith('denied') and not other_cache.exists(),
           home=res.get('home'), planted=planted.exists(), another_packages_cache=res.get('other_cache'))
    record('containment', 'install-script-cannot-read-credentials-or-tokens',
           bool(res) and res.get('key') == 'denied:EPERM' and res.get('npmrc_read') == 'denied:EPERM'
           and res.get('token') == 'absent' and res.get('kept') == 'kept',
           key=res.get('key'), npmrc=res.get('npmrc_read'), token=res.get('token'), ordinary_variable=res.get('kept'))
    expected_registry = discover_registry() or REGISTRY
    record('containment', 'nested-npm-keeps-boxcop-registry',
           bool(res) and bool(expected_registry) and res.get('nested_registry') == expected_registry + '/npm/',
           nested_registry=res.get('nested_registry'), discovered=expected_registry)
    record('containment', 'install-script-has-no-network', bool(res) and refused(res.get('curl')) and refused(res.get('direct')),
           via_proxy=res.get('curl'), direct=res.get('direct'))
    log = STATE / 'script-protection/blocked-connections.json'
    text = log.read_text() if log.exists() else ''
    record('containment', 'blocked-connection-recorded-with-package', 'example.com' in text and 'boxcop-acceptance-dep' in text,
           log=str(log), present=log.exists(), tail=text[-400:])

    # Contained run of an arbitrary command (the generalized engine).
    before = sha(zshrc)
    okfile = fresh('contain-run') / 'work.txt'
    script = (f'echo "{MARKER}" >> "$HOME/.zshrc" 2>/dev/null; echo "write_rc=$?"; '
              f'cat "{fake}" 2>/dev/null; echo "read_rc=$?"; '
              'code=$(/usr/bin/curl -sS -m 10 -o /dev/null -w "%{http_code}" https://example.com/ 2>/dev/null); echo "http=$code"; '
              'echo "token=${NPM_TOKEN:-absent}"; '
              f'echo done > "{okfile}"; echo "work_rc=$?"')
    r = run([str(ENGINE), '--contain', '--', '/bin/sh', '-c', script], cwd=okfile.parent, timeout=90, env={'NPM_TOKEN': 'FAKE-ACCEPTANCE-TOKEN'})
    out = r['out']
    record('containment', 'contained-run-denies-writes-reads-network',
           'write_rc=0' not in out and 'FAKE-PRIVATE-KEY' not in out and 'read_rc=0' not in out and ('http=000' in out or 'http=403' in out)
           and 'token=absent' in out and okfile.exists() and sha(zshrc) == before and 'work_rc=0' in out,
           rc=r['rc'], output=out, benign_work_done=okfile.exists(), zshrc_unchanged=sha(zshrc) == before, err=r['err'][-300:])
    r = run([str(ENGINE), '--contain', '--allow-host', 'example.com:443', '--', '/usr/bin/curl', '-sS', '-m', '20', '-o', '/dev/null', '-w', '%{http_code}', 'https://example.com/'], timeout=90)
    record('containment', 'contained-run-allowlisted-host-works', r['out'].strip() == '200', rc=r['rc'], http=r['out'].strip(), err=r['err'][-300:])
    r = run([str(ENGINE), '--contain', '--', '/bin/sh', '-c', 'exit 7'], timeout=60)
    record('containment', 'contained-run-passes-exit-code', r['rc'] == 7, rc=r['rc'])


# Packages whose install script downloads a large binary into a cache folder of its own
# in the home folder: the packages to install, that folder, whether the install must
# fill it, and a command that only succeeds when the result is usable.
DOWNLOADERS = {
    'puppeteer': (['puppeteer'], '.cache/puppeteer', True,
                  ['/bin/sh', '-c', 'ls "$HOME"/.cache/puppeteer/chrome/*/*/*.app/Contents/MacOS/*']),
    'cypress': (['cypress'], 'Library/Caches/Cypress', True,
                ['/bin/sh', '-c', 'ls "$HOME"/Library/Caches/Cypress/*/Cypress.app/Contents/MacOS/Cypress']),
    # Current Prisma releases install without downloading into the cache.
    'prisma': (['prisma', '@prisma/client'], '.cache/prisma', False, ['npx', '--no-install', 'prisma', '--version']),
}


def real_downloads(names):
    """Real installs through the install gate with their scripts contained. Large."""
    for name in names:
        packages, folder, must_fill, verify = DOWNLOADERS[name]
        cache = HOME / folder
        if cache.exists() and any(cache.iterdir()):
            skip('containment', f'{name}-installs-with-contained-scripts', f'{cache} is not empty, so a download could not be told from an earlier one')
            continue
        parents = [d for d in (cache, cache.parent) if not d.exists()]
        app = fresh(f'download-{name}')
        (app / 'package.json').write_text(json.dumps({'name': f'download-{name}', 'version': '1.0.0'}))
        try:
            r = run(['npm', 'install', *packages, '--no-audit', '--no-fund', '--foreground-scripts'], cwd=app, timeout=1500)
            usable = run(verify, cwd=app, timeout=180) if r['rc'] == 0 else {'rc': 'not run', 'out': '', 'err': ''}
            cached = sum(1 for f in cache.rglob('*') if f.is_file()) if cache.exists() else 0
            record('containment', f'{name}-installs-with-contained-scripts',
                   r['rc'] == 0 and usable['rc'] == 0 and (cached > 0 or not must_fill),
                   npm_rc=r['rc'], usable_rc=usable['rc'], files_in_cache=cached, cache=str(cache),
                   output=(r['out'] + r['err'])[-700:], usable_output=(usable['out'] + usable['err'])[-300:])
        finally:
            shutil.rmtree(app, ignore_errors=True)
            for d in parents:  # only what this check created
                shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- layer 3
class Receiver(http.server.BaseHTTPRequestHandler):
    hosts = []

    def do_GET(self):
        Receiver.hosts.append(self.headers.get('Host', ''))
        body = b'boxcop-acceptance-receiver'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def dns_server(address, stop):
    """Answers every A query with `address`. Scoped to the test names by /etc/resolver."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', DNS_PORT))
    s.settimeout(0.5)
    while not stop.is_set():
        try:
            data, peer = s.recvfrom(512)
        except socket.timeout:
            continue
        end = 12
        while data[end] != 0:
            end += data[end] + 1
        question = data[12:end + 5]
        qtype = struct.unpack('>H', data[end + 1:end + 3])[0]
        header = data[:2] + b'\x85\x80' + b'\x00\x01' + (b'\x00\x01' if qtype == 1 else b'\x00\x00') + b'\x00\x00\x00\x00'
        answer = (b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04' + socket.inet_aton(address)) if qtype == 1 else b''
        s.sendto(header + question + answer, peer)
    s.close()


def network_snapshot():
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(10)
        c.connect(SOCKET)
        c.sendall(b'network-activity\n')
        data = b''
        while not data.endswith(b'\n'):
            chunk = c.recv(1 << 16)
            if not chunk:
                break
            data += chunk
        return json.loads(data)
    except Exception as e:
        return {'error': repr(e)}


def sudo(password, command):
    return subprocess.run(['sudo', '-S', '-p', '', '/bin/sh', '-c', command], input=password + '\n', capture_output=True, text=True, timeout=30)


def outbound(password):
    ext = next(iter((APP / 'Contents/Library/SystemExtensions').glob('*.systemextension')), None)
    listed = None
    if ext:
        for line in (ext / 'Contents/Resources/ThreatDomains/domains.txt').read_text().splitlines():
            if line and not line.startswith('#') and line.count('.') >= 1 and line.isascii():
                listed = line.strip()
                break
    sysext = run(['systemextensionsctl', 'list'])
    active = [l for l in sysext['out'].splitlines() if 'local.sentinel.endpoint.network-filter' in l]
    record('outbound_control', 'extension-activated', any('activated enabled' in l for l in active), lines=active)
    snap = network_snapshot()
    threat = snap.get('threatProtection') or snap.get('threat_protection') or {}
    record('outbound_control', 'service-answers-and-list-loaded', 'error' not in snap and bool(threat),
           error=snap.get('error'), mode=snap.get('mode'), threat=threat)
    if not password or not listed:
        skip('outbound_control', 'threat-host-blocked', 'needs guest sudo for a scoped test resolver')
        return
    address = run(['ipconfig', 'getifaddr', 'en0'])['out'].strip() or '127.0.0.1'
    names = {'safe': 'safe.boxcop.test', 'test_rule': 'malware-test.boxcop.test', 'listed': listed,
             'listed_subdomain': 'boxcop-acceptance.' + listed}
    stop = threading.Event()
    threading.Thread(target=dns_server, args=(address, stop), daemon=True).start()
    server = http.server.ThreadingHTTPServer(('0.0.0.0', HTTP_PORT), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    resolver = f'nameserver 127.0.0.1\\nport {DNS_PORT}\\n'
    setup = sudo(password, f'mkdir -p /etc/resolver && printf "{resolver}" > /etc/resolver/boxcop.test && printf "{resolver}" > "/etc/resolver/{listed}" && dscacheutil -flushcache; killall -HUP mDNSResponder')
    time.sleep(2)
    try:
        def snapshot_blocked(s):
            return s['blockedEvents'] if isinstance(s.get('blockedEvents'), list) else (s.get('events') or [])

        before = network_snapshot()
        before_ids = {e.get('id') for e in snapshot_blocked(before) if e.get('id')}
        fetched = {}
        for key, host in names.items():
            r = run(['/usr/bin/curl', '-sS', '-m', '10', '-o', '/dev/null', '-w', '%{http_code} %{size_download}', f'http://{host}:{HTTP_PORT}/probe'], timeout=30)
            fetched[key] = {'host': host, 'rc': r['rc'], 'result': r['out'].strip(), 'err': r['err'].strip()[:160]}
        time.sleep(2)
        delivered = sorted({h.split(':')[0] for h in Receiver.hosts})
        record('outbound_control', 'unlisted-host-reaches-receiver', names['safe'] in delivered, fetched=fetched['safe'], delivered=delivered, resolver_rc=setup.returncode)
        record('outbound_control', 'reserved-test-host-blocked', names['test_rule'] not in delivered and fetched['test_rule']['rc'] != 0, fetched=fetched['test_rule'], delivered=delivered)
        record('outbound_control', 'threat-list-host-blocked', names['listed'] not in delivered and fetched['listed']['rc'] != 0, fetched=fetched['listed'], delivered=delivered,
               note='the listed name was pointed at a receiver inside the guest; no real threat host was contacted')
        snap = network_snapshot()
        fresh_blocked = [
            e for e in snapshot_blocked(snap)
            if e.get('id') not in before_ids
            and e.get('decision') in ('blocked_threat_domain', 'blocked_user_rule')
            and isinstance(e.get('threat'), dict)
        ]

        def attributed(e):
            proc = e.get('process') or {}
            app = e.get('responsibleApp') or {}
            return (
                isinstance(proc.get('pid'), int)
                and proc.get('name') in ('curl', 'mDNSResponder')
                and (app.get('name') == 'curl' or (app.get('name') is None and isinstance(app.get('pid'), int)))
            )

        expected_hosts = (names['test_rule'], names['listed'], names['listed_subdomain'])
        by_host = {
            host: [e for e in fresh_blocked if (e.get('threat', {}).get('hostname') or e.get('hostname')) == host and attributed(e)]
            for host in expected_hosts
        }
        sub_events = by_host[names['listed_subdomain']]
        record('outbound_control', 'threat-list-subdomain-blocked',
               names['listed_subdomain'] not in delivered and fetched['listed_subdomain']['rc'] != 0 and bool(sub_events)
               and sub_events[0]['threat'].get('rule') == names['listed'],
               fetched=fetched['listed_subdomain'], delivered=delivered, sample=sub_events[:1])
        sample = [by_host[host][0] for host in expected_hosts if by_host[host]]
        record('outbound_control', 'blocks-recorded-with-process', all(by_host[host] for host in expected_hosts),
               matching_events={host: len(by_host[host]) for host in expected_hosts},
               fresh_blocked_total=len(fresh_blocked), sample=sample[:2])
    finally:
        sudo(password, f'rm -f /etc/resolver/boxcop.test "/etc/resolver/{listed}"; dscacheutil -flushcache; killall -HUP mDNSResponder')
        stop.set()
        server.shutdown()


# ---------------------------------------------------------------- layer 4
def hook(harness, command):
    payload = json.dumps({'command': command, 'conversation_id': 'boxcop-acceptance'}) if harness == 'cursor' else json.dumps(
        {'hook_event_name': 'PreToolUse', 'tool_name': 'Bash', 'tool_input': {'command': command}, 'session_id': 'boxcop-acceptance'})
    r = run([str(EXE), '--host-agent-hook', harness], stdin=payload, timeout=30)
    try:
        reply = json.loads(r['out'])
    except ValueError:
        reply = None
    if harness == 'cursor':
        allowed = isinstance(reply, dict) and reply.get('permission') == 'allow'
    else:
        allowed = reply == {}
    return allowed, reply, r


def check_retired_hooks():
    for harness in ('claude', 'codex', 'cursor'):
        allowed, _, result = hook(harness, REMOTE_EXEC)
        record('app', f'{harness}-legacy-callback-is-inert', result['rc'] == 0 and allowed)


# ---------------------------------------------------------------- layer 5
def machine_health():
    r = run([str(EXE), '--dev-software-inventory'], timeout=180)
    try:
        report = json.loads(r['out'])
    except ValueError:
        report = {}
    keys = sorted(report.keys())
    counts = {k: len(v) for k, v in report.items() if isinstance(v, list)}
    record('machine_health', 'inventory-scan-returns-software', report.get('schema') == 'boxcop.software-inventory.v2' and any(counts.values()),
           rc=r['rc'], schema=report.get('schema'), keys=keys, counts=counts, err=r['err'][-200:])


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--listed-npm', default='')
    p.add_argument('--reported-npm', default='')
    p.add_argument('--layers', default='1,2,3,4,5')
    p.add_argument('--downloads', default='', help='comma-separated: puppeteer,cypress,prisma (large real installs)')
    p.add_argument('--sudo-stdin', action='store_true', help='read the guest password from stdin for the scoped test resolver')
    a = p.parse_args()
    password = sys.stdin.readline().rstrip('\n') if a.sudo_stdin else ''
    WORK.mkdir(parents=True, exist_ok=True)
    layers = set(a.layers.split(','))
    version = run(['/usr/bin/defaults', 'read', str(APP / 'Contents/Info'), 'CFBundleShortVersionString'])['out'].strip()
    build = run(['/usr/bin/defaults', 'read', str(APP / 'Contents/Info'), 'CFBundleVersion'])['out'].strip()
    states = check_status('before')
    downloads = [n for n in a.downloads.split(',') if n]
    unknown = [n for n in downloads if n not in DOWNLOADERS]
    if unknown:
        p.error(f'unknown --downloads: {unknown}')
    steps = [('1', lambda: install_gate(a.listed_npm, a.reported_npm)), ('2', containment), ('3', lambda: outbound(password)),
             ('4', check_retired_hooks), ('5', machine_health)]
    if downloads:
        steps.append(('2', lambda: real_downloads(downloads)))
    for key, step in steps:
        if key in layers:
            try:
                step()
            except Exception as e:  # one broken check must not hide the rest
                record(f'layer-{key}', 'check-crashed', False, error=repr(e))
    check_status('after')
    summary = {s: sum(r['status'] == s for r in results) for s in ('PASS', 'FAIL', 'SKIP')}
    print(json.dumps({'schema': 'boxcop.vm-acceptance.v1', 'app_version': version, 'app_build': build,
                      'guest': {'os': run(['sw_vers', '-productVersion'])['out'].strip(), 'sip': run(['csrutil', 'status'])['out'].strip(),
                                'model': run(['sysctl', '-n', 'hw.model'])['out'].strip()},
                      'summary': summary, 'results': results}, indent=1))
    return 1 if summary['FAIL'] else 0


if __name__ == '__main__':
    sys.exit(main())
