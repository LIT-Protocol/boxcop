# Homebrew Cask for BoxCop

This directory holds the Homebrew cask definition for BoxCop (`Casks/boxcop.rb`)
and a deterministic renderer (`render_cask.py`) for updating it from a GitHub
release's `SHA256SUMS` file.

## User install commands

The tap is published at [`LIT-Protocol/homebrew-tap`](https://github.com/LIT-Protocol/homebrew-tap).
Users on Apple silicon Macs running macOS 14 or later can install BoxCop with:

```sh
brew install --cask lit-protocol/tap/boxcop
```

Or tap first, then install:

```sh
brew tap lit-protocol/tap
brew install --cask boxcop
```

*(Note: newer Homebrew versions may prompt you to trust a third-party tap first
with `brew trust lit-protocol/tap`.)*

### Upgrade and uninstall

- **In-app updates:** BoxCop includes Ed25519-signed Sparkle updates
  (`auto_updates true`), so `brew upgrade` skips BoxCop (Sparkle updates it
  in-app) unless `--greedy` is passed.
- **Uninstall (preserves user data):** Before uninstalling, open **BoxCop →
  Settings → Remove BoxCop's integrations** and wait until BoxCop reports
  `You can now delete BoxCop.` so `~/.npmrc`, agent hooks, and the macOS
  network filter are cleanly restored (keep BoxCop installed and retry if
  removal reports an error). Then run:
  ```sh
  brew uninstall --cask boxcop
  ```
  Plain `uninstall` quits `local.sentinel.endpoint` and removes
  `/Applications/BoxCop.app` while preserving
  `~/Library/Application Support/BoxCop/`.
- **Remove user data too:**
  ```sh
  brew uninstall --cask --zap boxcop
  ```
  Network extension history under
  `/Library/Application Support/BoxCopNetwork.noindex` requires administrator
  privileges and is removed manually if desired.

## Updating the cask for a new release

After `.github/workflows/release.yml` publishes `v$VERSION`, download its
`SHA256SUMS` asset into a private temporary directory and regenerate
`Casks/boxcop.rb`:

```sh
VERSION=1.1.2
tmp="$(mktemp -d)"
curl -fsSL "https://github.com/LIT-Protocol/boxcop/releases/download/v${VERSION}/SHA256SUMS" -o "$tmp/SHA256SUMS"
curl -fsSL "https://github.com/LIT-Protocol/boxcop/releases/download/v${VERSION}/BoxCop-${VERSION}-arm64.dmg" -o "$tmp/BoxCop-${VERSION}-arm64.dmg"
(cd "$tmp" && grep "  BoxCop-${VERSION}-arm64.dmg\$" SHA256SUMS | shasum -a 256 -c -)
python3.12 packaging/homebrew/render_cask.py --version "$VERSION" --checksums "$tmp/SHA256SUMS"
rm -rf "$tmp"
```

Audit the rendered cask in a local tap before publishing, then copy
`packaging/homebrew/Casks/boxcop.rb` to `Casks/boxcop.rb` in
`LIT-Protocol/homebrew-tap`, push, and verify the published tap with
`brew tap lit-protocol/tap && brew update && brew style lit-protocol/tap && brew audit --cask --strict --online lit-protocol/tap/boxcop && brew livecheck --cask lit-protocol/tap/boxcop`.

## Verification notes (`v1.1.2`)

Validated on Apple Silicon macOS (`arm64`) against non-prerelease GitHub
release `v1.1.2` (`build-evidence.json` channel `beta`, matching
`.github/workflows/release.yml`; `BoxCop-1.1.2-arm64.dmg`, SHA-256
`cde00dd47da0ae694056f1abafaf72c64ba8ceb4aac6a4254091818cd4f4cd65`), published
in [`LIT-Protocol/homebrew-tap`](https://github.com/LIT-Protocol/homebrew-tap)
at commit `5bed9ef`:

### Published tap audit (2026-12-16)

- `LIT-Protocol/homebrew-tap` `Verify Casks` CI workflow (`macos-15`): passed
  on `5bed9ef` (`brew style` + `brew audit --cask --strict --online`).
- `brew tap lit-protocol/tap && brew trust lit-protocol/tap && brew update` on
  an Apple Silicon host, followed by:
  - `brew style lit-protocol/tap`: `2 files inspected, no offenses detected`
  - `brew audit --cask --strict --online lit-protocol/tap/boxcop`: passed
    (downloaded, checksum-verified, and extracted `BoxCop-1.1.2-arm64.dmg`)
  - `brew livecheck --cask lit-protocol/tap/boxcop`: `boxcop: 1.1.2 ==> 1.1.2`
  - `brew info --cask lit-protocol/tap/boxcop`: `arm64 architecture ✔, macOS >= 14 ✔`

### Install, launch, and uninstall cycle on an existing VM (2026-12-16)

Run on the `Sentinel Beta Acceptance` UTM guest (`VirtualMac2,1`, macOS `14.6.1`
Sonoma, SIP enabled; see [`docs/vm-lab.md`](../../docs/vm-lab.md)) after
quitting and moving aside the pre-existing `/Applications/BoxCop.app` so
`/Applications/BoxCop.app` was absent before install (the guest already held
prior BoxCop state and an approved network extension, so this was not a pristine
macOS image). Because the guest has no Xcode Command Line Tools installed,
Homebrew was staged from its `main` tarball (not a tagged Homebrew release in
`/opt/homebrew`) in a temporary prefix (`~/SentinelLab/homebrew-test`) with the
`LIT-Protocol/homebrew-tap` `5bed9ef` archive extracted under
`Library/Taps/lit-protocol/homebrew-tap` (using the guest's existing `git`
2.39.5 binary for `HOMEBREW_GIT_PATH`), then removed after the run.

- `brew trust lit-protocol/tap` (required before loading the third-party cask;
  matches the note above).
- `brew install --cask lit-protocol/tap/boxcop`: fetched and verified
  `BoxCop-1.1.2-arm64.dmg` and moved `BoxCop.app` to `/Applications/BoxCop.app`
  (`CFBundleShortVersionString` `1.1.2`, `CFBundleVersion` `1797294012`,
  `CFBundleIdentifier` `local.sentinel.endpoint`), displaying the caveats block.
- `codesign --verify --deep --strict /Applications/BoxCop.app`:
  `valid on disk`, `satisfies its Designated Requirement`.
- `spctl --assess --type execute -vv /Applications/BoxCop.app`:
  `accepted`, `source=Notarized Developer ID`.
- `/Applications/BoxCop.app/Contents/MacOS/BoxCop --check-updater-startup`:
  `UPDATER_STARTUP_PASS`.
- `open -a /Applications/BoxCop.app`: launched `BoxCop`, `boxcop-engine`, and
  `BoxCopNetworkFilter`; `BoxCop --status --json` reported
  `"overall": "protected"` with all four layers `on` (`125,133` listed hosts).
- `brew uninstall --cask boxcop` (run while `BoxCop 1.1.2` was running):
  `Application 'local.sentinel.endpoint' quit successfully.` (`BoxCop` and
  `boxcop-engine` exited), removed `/Applications/BoxCop.app`, and purged
  `Caskroom/boxcop/1.1.2`.
- **User data preservation:** confirmed `~/Library/Application Support/BoxCop`
  remained intact after `brew uninstall` — an inert sentinel file
  (`.brew-uninstall-check`, SHA-256 `f4059b5b5b32ede54a1917890f3e4aa7d70b716a0f10b8724006bcb9ebe8590d`)
  and `~/.npmrc` (SHA-256 `bb2aacce5bd1c9283e82738716cd81e15b1c163e897f784dae8cb9e22cab6a49`)
  were unchanged, `events.sqlite3` remained present, and all five `zap trash:`
  paths were observed on disk prior to uninstall. (`--zap` itself was not run on
  the shared lab guest, and the system extension stayed loaded until replaced
  because `Remove BoxCop's integrations` was intentionally skipped to preserve
  the guest's approved extension — so the caveat-recommended
  `Remove BoxCop's integrations` → `brew uninstall` order was not exercised. The
  prior lab `BoxCop.app` was restored and re-verified afterward.)
