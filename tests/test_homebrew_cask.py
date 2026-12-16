"""Checks for the BoxCop Homebrew cask and its renderer."""
import importlib.util
from pathlib import Path
import re
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOMEBREW_DIR = ROOT / "packaging/homebrew"
CASK_PATH = HOMEBREW_DIR / "Casks/boxcop.rb"
RENDERER_PATH = HOMEBREW_DIR / "render_cask.py"


def load_renderer():
    spec = importlib.util.spec_from_file_location("render_cask", RENDERER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_checked_in_cask_matches_renderer_and_invariants():
    renderer = load_renderer()
    text = CASK_PATH.read_text(encoding="utf-8")

    version_match = re.search(r'^  version "([^"]+)"$', text, re.MULTILINE)
    sha_match = re.search(r'^  sha256 "([^"]+)"$', text, re.MULTILINE)
    assert version_match is not None, "cask must declare version"
    assert sha_match is not None, "cask must declare sha256"

    version = version_match.group(1)
    digest = sha_match.group(1)
    assert text == renderer.render_cask(version, digest)

    assert 'url "https://github.com/LIT-Protocol/boxcop/releases/download/v#{version}/BoxCop-#{version}-arm64.dmg"' in text
    assert 'homepage "https://boxcop.litprotocol.com/"' in text
    assert "depends_on arch: :arm64" in text
    assert "depends_on macos: :sonoma" in text
    assert 'app "BoxCop.app"' in text
    # Uninstall must be a single quit-only stanza with no destructive keys.
    uninstall_blocks = re.findall(
        r"(?ms)^  uninstall\b.*?(?=\n\n|\n  [a-z_]+\b|\nend\b)", text
    )
    assert uninstall_blocks == ['  uninstall quit: "local.sentinel.endpoint"']

    # Only zap removes user data, and the zap trash list is checked explicitly.
    zap_match = re.search(r"(?ms)^  zap trash: \[\n(.*?)\n  \]$", text)
    assert zap_match is not None, "cask must declare zap trash list"
    zap_entries = re.findall(r'^    "([^"]+)",$', zap_match.group(1), re.MULTILINE)
    assert zap_entries == [
        "~/Library/Application Support/BoxCop",
        "~/Library/Caches/local.sentinel.endpoint",
        "~/Library/HTTPStorages/local.sentinel.endpoint",
        "~/Library/HTTPStorages/local.sentinel.endpoint.binarycookies",
        "~/Library/Preferences/local.sentinel.endpoint.plist",
    ]

    # Verification notes in packaging/homebrew/README.md stay aligned with the checked-in cask.
    readme = (HOMEBREW_DIR / "README.md").read_text(encoding="utf-8")
    assert f"v{version}" in readme
    assert digest in readme


def test_sha256_from_checksums_extracts_versioned_arm64_dmg():
    renderer = load_renderer()
    sample = "\n".join([
        "313ae51f9162ac08d58b87abdbd80db9f7564caede775e565578e80c82a10b4c  BoxCop-1.1.1-arm64-symbols.zip",
        "43c61bd7a505df273736fa7adda385085ba0893bf637ea10acd9ea9978989821  BoxCop-1.1.1-arm64.dmg",
        "43c61bd7a505df273736fa7adda385085ba0893bf637ea10acd9ea9978989821  BoxCop-arm64.dmg",
    ])
    assert renderer.sha256_from_checksums(sample, "1.1.1") == (
        "43c61bd7a505df273736fa7adda385085ba0893bf637ea10acd9ea9978989821"
    )
    assert renderer.sha256_from_checksums(sample, "v1.1.1") == (
        "43c61bd7a505df273736fa7adda385085ba0893bf637ea10acd9ea9978989821"
    )
    with pytest.raises(ValueError, match="Could not find"):
        renderer.sha256_from_checksums(sample, "1.1.2")


def test_renderer_rejects_invalid_inputs():
    renderer = load_renderer()
    with pytest.raises(ValueError, match="major.minor.patch"):
        renderer.validate_version("1.1.1-beta.1")
    with pytest.raises(ValueError, match="SHA-256"):
        renderer.validate_sha256("not-a-sha")


def test_renderer_cli_check_and_write(tmp_path):
    checksums = tmp_path / "SHA256SUMS"
    digest = "a" * 64
    checksums.write_text(f"{digest}  BoxCop-2.0.0-arm64.dmg\n", encoding="utf-8")
    out = tmp_path / "Casks/boxcop.rb"

    write_run = subprocess.run(
        [sys.executable, str(RENDERER_PATH), "--version", "2.0.0", "--checksums", str(checksums), "--output", str(out)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "BoxCop 2.0.0" in write_run.stdout

    check_ok = subprocess.run(
        [sys.executable, str(RENDERER_PATH), "--version", "2.0.0", "--sha256", digest, "--output", str(out), "--check"],
        capture_output=True,
        text=True,
    )
    assert check_ok.returncode == 0

    check_mismatch = subprocess.run(
        [sys.executable, str(RENDERER_PATH), "--version", "2.0.1", "--sha256", digest, "--output", str(out), "--check"],
        capture_output=True,
        text=True,
    )
    assert check_mismatch.returncode == 1
