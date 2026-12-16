#!/usr/bin/env python3
"""Render or verify the BoxCop Homebrew cask from a release version and SHA-256."""
import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASK = ROOT / "packaging/homebrew/Casks/boxcop.rb"
VERSION_RE = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_version(version: str) -> str:
    cleaned = version.strip().removeprefix("v")
    if not VERSION_RE.fullmatch(cleaned):
        raise ValueError(f"Expected numeric major.minor.patch version, got {version!r}")
    return cleaned


def validate_sha256(digest: str) -> str:
    cleaned = digest.strip().lower()
    if not SHA256_RE.fullmatch(cleaned):
        raise ValueError(f"Expected 64-character hex SHA-256, got {digest!r}")
    return cleaned


def sha256_from_checksums(text: str, version: str) -> str:
    target = f"BoxCop-{validate_version(version)}-arm64.dmg"
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].lstrip("*") == target:
            return validate_sha256(parts[0])
    raise ValueError(f"Could not find {target} in SHA256SUMS")


def render_cask(version: str, sha256: str) -> str:
    version = validate_version(version)
    sha256 = validate_sha256(sha256)
    return f'''cask "boxcop" do
  version "{version}"
  sha256 "{sha256}"

  url "https://github.com/LIT-Protocol/boxcop/releases/download/v#{{version}}/BoxCop-#{{version}}-arm64.dmg"
  name "BoxCop"
  desc "Local guardrails for AI coding agents and package installs"
  homepage "https://boxcop.litprotocol.com/"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  depends_on arch: :arm64
  depends_on macos: :sonoma

  app "BoxCop.app"

  uninstall quit: "local.sentinel.endpoint"

  zap trash: [
    "~/Library/Application Support/BoxCop",
    "~/Library/Caches/local.sentinel.endpoint",
    "~/Library/HTTPStorages/local.sentinel.endpoint",
    "~/Library/HTTPStorages/local.sentinel.endpoint.binarycookies",
    "~/Library/Preferences/local.sentinel.endpoint.plist",
  ]

  caveats <<~EOS
    Before uninstalling or zapping BoxCop, open BoxCop -> Settings ->
    "Remove BoxCop's integrations" and wait until BoxCop confirms
    "You can now delete BoxCop." so ~/.npmrc, agent hooks, and the macOS
    network filter are cleanly restored. Keep BoxCop installed and retry
    if removal reports an error.

    Network extension history under
    /Library/Application Support/BoxCopNetwork.noindex requires administrator
    privileges to remove manually.
  EOS
end
'''


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Tagged release version (e.g. 1.1.1)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sha256", help="SHA-256 hex digest of BoxCop-<version>-arm64.dmg")
    source.add_argument("--checksums", type=Path, help="Path to the release SHA256SUMS file")
    parser.add_argument("--output", type=Path, default=DEFAULT_CASK, help="Destination cask path")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if output does not match")
    args = parser.parse_args(argv)

    version = validate_version(args.version)
    digest = (
        validate_sha256(args.sha256)
        if args.sha256
        else sha256_from_checksums(args.checksums.read_text(encoding="utf-8"), version)
    )
    rendered = render_cask(version, digest)
    if args.check:
        if not args.output.is_file() or args.output.read_text(encoding="utf-8") != rendered:
            print(f"{args.output} is out of date for BoxCop {version}", file=sys.stderr)
            return 1
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Wrote {args.output} for BoxCop {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
