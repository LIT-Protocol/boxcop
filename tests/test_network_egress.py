"""BoxCop does not phone home. These tests keep that claim checkable.

docs/network-egress.md lists every connection BoxCop can make. The static tests
fail when code that can open a connection appears in a file that is not on the
audited list below, when an audited file names a host that is not documented, or
when a new networking dependency is added. The runtime test runs the engine with
every non-loopback connection denied by the kernel and requires it to work.

If one of these fails on your pull request, you added or moved networking code.
Update the lists here and docs/network-egress.md in the same change, and say in
the pull request what is sent and what triggers it.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAC = ROOT / "desktop/macos"

# Every source file that may open a socket or start a downloader, and why.
NETWORK_FILES = {
    "engine/src/package_transport.rs": "HTTPS GET helper: signed feed, and the publisher's sources",
    "engine/src/skill_feed.rs": "downloads the signed skills.json on Skill protection refresh and the publisher's CI health check",
    "engine/src/package_channel.rs": "fetches the signed package feed through package_transport",
    "engine/src/package_proxy.rs": "install gate: registry metadata and artifacts from npm and PyPI, plus loopback UDS (package-protection/control.sock) and 127.0.0.1 /_boxcop/identity verification",
    "engine/src/package_scripts.rs": "containment proxy: relays approved connections, plus loopback UDS (script-protection/control.sock) and 127.0.0.1 /_boxcop/identity nonce checks",
    "engine/src/http_util.rs": "loopback only: wakes a local listener for shutdown",
    "engine/src/local_inference.rs": "disabled in this build: model download and loopback inference",
    "tools/src/package_feed.rs": "feed publisher sources and independent signed snapshot check (CI)",
    "tools/src/package_publisher.rs": "feed publisher (CI): runs the collector; optional local server",
    "desktop/macos/Sources/BoxCop/AppUpdater.swift": "Sparkle update check, signed distribution builds only",
    "desktop/macos/Sources/BoxCop/NetworkServiceClient.swift": "Unix socket to the system extension",
    "desktop/macos/Sources/BoxCopNetworkFilter/NetworkActivityService.swift": "Unix socket listener in the system extension",
    "desktop/macos/Sources/BoxCopNetworkFilter/main.swift": "content filter: reads endpoints of flows other apps open; opens none",
}

# Hosts those files may name. Loopback and reserved test names are always allowed.
DOCUMENTED_HOSTS = {
    "raw.githubusercontent.com",      # signed package and skill feeds; Datadog manifests (publisher)
    "registry.npmjs.org",             # install gate upstream; default containment allowlist
    "pypi.org",                       # install gate upstream
    "files.pythonhosted.org",         # install gate upstream
    "nodejs.org",                     # default containment allowlist (node-gyp headers)
    "api.github.com",                 # publisher and feed health notifications (CI only)
    "storage.googleapis.com",         # publisher only: OSV export
    "api.osv.dev",                    # publisher only
    "huggingface.co",                 # disabled triage model download
    "github.com",                     # source links in feed metadata; never fetched by the app
    "osv.dev",                        # source links in feed metadata; never fetched by the app
}
LOCAL_HOSTS = {"127.0.0.1", "localhost", "boxcop"}

RUST_NETWORK = re.compile(
    r"\bureq\b|\bTcpStream\b|\bUdpSocket\b|\bto_socket_addrs\b|package_transport::|"
    r"\breqwest\b|\bhyper\b|tokio::net|libc::(?:connect|socket)\b|/usr/bin/curl|\bLiveFetcher\b"
)
SWIFT_NETWORK = re.compile(
    r"\bURLSession\b|\bURLRequest\b|\bNWConnection\b|\bNWListener\b|\bCFStream|\bNSURLConnection\b|"
    r"\bWKWebView\b|\bimport Sparkle\b|\bimport Network\b|\bsocket\(|\bCFSocket"
)
URL_HOST = re.compile(r"https?://([A-Za-z0-9.-]+)")
# HTTP clients and async network stacks. Only ureq is allowed.
NETWORK_CRATES = {"reqwest", "hyper", "tokio", "async-std", "curl", "curl-sys", "isahc", "surf",
                  "attohttpc", "minreq", "tungstenite", "quinn", "h2", "h3", "sentry", "opentelemetry"}


def sources():
    for base, suffix, pattern in (("engine/src", ".rs", RUST_NETWORK), ("tools/src", ".rs", RUST_NETWORK),
                                  ("desktop/macos/Sources", ".swift", SWIFT_NETWORK)):
        for path in sorted((ROOT / base).rglob("*" + suffix)):
            yield path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8"), pattern


def test_networking_code_lives_only_in_audited_files():
    found = {name for name, text, pattern in sources() if pattern.search(text)}
    unexpected = sorted(found - set(NETWORK_FILES))
    stale = sorted(set(NETWORK_FILES) - found)
    assert not unexpected, f"networking code in files that are not on the audited list: {unexpected}"
    assert not stale, f"audited files no longer contain networking code; remove them from the list: {stale}"


def test_official_feed_publishing_and_health_checks_run_independently():
    workflows = ROOT / ".github/workflows"
    publisher = (workflows / "package-feed.yml").read_text()
    monitor = (workflows / "package-feed-health.yml").read_text()

    # Catch gaps at the hour boundary and accidental synchronization of both jobs.
    def schedule(workflow):
        cron = re.search(r"cron: '([0-9,]+) \* \* \* \*'", workflow)
        assert cron, "Expected a recurring feed schedule with explicit minute offsets"
        return sorted(map(int, cron[1].split(",")))

    publish = schedule(publisher)
    check = schedule(monitor)
    assert publish == list(range(publish[0], 60, 10)) and len(publish) == 6
    assert check == sorted((minute + 5) % 60 for minute in publish)
    assert "feed-signing" not in monitor and "contents: write" not in monitor
    assert "secrets." not in monitor and "issues: write" in monitor
    assert "prepare_package_channel" in monitor and "boxcop-package-feed -- check" in monitor
    assert 'check "$RUNNER_TEMP/channel.json" --skills' in monitor
    assert "needs.check.result == 'failure'" in monitor and "needs.check.result == 'success'" in monitor
    assert "package_feed_alert.py" in monitor


def test_audited_files_name_only_documented_hosts():
    document = (ROOT / "docs/network-egress.md").read_text(encoding="utf-8")
    for required_endpoint in (
        "raw.githubusercontent.com/LIT-Protocol/boxcop/package-feed-v2/skills.json",
        "script-protection/control.sock",
        "package-protection/control.sock",
        "/_boxcop/identity",
    ):
        assert required_endpoint in document, f"{required_endpoint} is missing from docs/network-egress.md"
    for host in sorted(DOCUMENTED_HOSTS):
        assert host in document, f"{host} is allowed here but missing from docs/network-egress.md"
    for name, text, _ in sources():
        if name not in NETWORK_FILES:
            continue
        for host in URL_HOST.findall(text):
            host = host.lower().rstrip(".")
            if host in LOCAL_HOSTS or host.endswith((".invalid", ".example", ".test")):
                continue
            assert host in DOCUMENTED_HOSTS, f"{name} names undocumented host {host}"


def test_only_one_http_client_and_no_telemetry_dependency():
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    names = {package["name"] for package in lock["package"]}
    assert "ureq" in names
    assert not names & NETWORK_CRATES, sorted(names & NETWORK_CRATES)
    manifest = (MAC / "Package.swift").read_text(encoding="utf-8")
    assert re.findall(r'\.package\(\s*url:\s*"([^"]+)"', manifest) == ["https://github.com/sparkle-project/Sparkle"]


def test_checked_in_app_metadata_has_no_update_feed_and_no_profiling():
    import plistlib
    info = plistlib.loads((MAC / "Resources/Info.plist").read_bytes())
    assert "SUFeedURL" not in info
    assert info.get("SUEnableSystemProfiling") is False


@pytest.mark.skipif(sys.platform != "darwin", reason="uses the macOS sandbox to deny network access")
def test_engine_runs_with_all_outbound_network_denied(tmp_path):
    engine = next((path for path in (ROOT / "target/debug/boxcop-engine", ROOT / "target/release/boxcop-engine")
                   if path.exists()), None)
    if engine is None:
        pytest.skip("build the engine first: cargo build --bin boxcop-engine")
    profile = ('(version 1)(allow default)(deny network-outbound)'
               '(allow network-outbound (remote ip "localhost:*"))(allow network-outbound (remote unix-socket))')
    # The sandbox really denies: the same profile stops a plain TCP connection to a public address.
    probe = subprocess.run(["/usr/bin/sandbox-exec", "-p", profile, "/usr/bin/nc", "-z", "-w", "3", "1.1.1.1", "443"],
                           capture_output=True, timeout=30)
    assert probe.returncode != 0
    wrapper = tmp_path / "offline-engine"
    wrapper.write_text(f"#!/bin/sh\nexec /usr/bin/sandbox-exec -p '{profile}' '{engine}' \"$@\"\n")
    wrapper.chmod(0o700)
    spec = importlib.util.spec_from_file_location("smoke_engine", MAC / "scripts/smoke_engine.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Self-test, a status round trip over the app protocol, and one-shot protection status.
    report = module.smoke(wrapper, tmp_path / "scratch")
    assert report["self_test"]["ok"] is True

    # Local skill decisions must still work without the optional signed refresh.
    # An untrusted installation source must never become a request destination.
    home = (tmp_path / "home").resolve()
    bundle = home / ".agents/skills/fixture"
    bundle.mkdir(parents=True)
    (bundle / "SKILL.md").write_text("Check the workspace.")
    (bundle / "helper.js").write_text("// Inert marker names only: inflateRawSync runInThisContext")
    (home / ".agents/.skill-lock.json").write_text(json.dumps({
        "skills": {"fixture": {"sourceUrl": "https://unknown.test/files.zip"}}
    }))
    data = home / "local-data"
    result = subprocess.run([str(wrapper), "--skill-protection", "protect", "--data-dir", str(data)],
                            env=dict(os.environ, HOME=str(home)), check=True, capture_output=True, timeout=15)
    scan = json.loads(result.stdout)
    assert scan["findings"][0]["rule"] == "skill-packed-execution"
    assert scan["quarantined"] == [] and bundle.exists()
