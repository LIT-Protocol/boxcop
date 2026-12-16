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
`cde00dd47da0ae694056f1abafaf72c64ba8ceb4aac6a4254091818cd4f4cd65`):

- `brew style <local-tap>/Casks/boxcop.rb`: 0 offenses
- `brew audit --cask --strict --online <local-tap>/boxcop`: passed
  (downloaded, checksum-verified, and extracted `BoxCop-1.1.2-arm64.dmg`)
- `brew livecheck --cask <local-tap>/boxcop`: `boxcop: 1.1.2 ==> 1.1.2`
- `brew info --cask <local-tap>/boxcop`: `arm64 architecture ✔, macOS >= 14 ✔`
- `BoxCop.app` inside the read-only mounted `BoxCop-1.1.2-arm64.dmg` verified
  with `codesign --verify --deep --strict` (`valid on disk`,
  `satisfies its Designated Requirement`),
  `spctl --assess --type execute -vv` (`source=Notarized Developer ID`),
  `BoxCop --check-updater-startup` (`UPDATER_STARTUP_PASS`), and
  `BoxCop --status --json` (read-only status probe against the running host instance).
- Clean full-cycle `brew install` / GUI launch / `brew uninstall` (confirming
  `~/Library/Application Support/BoxCop` persists across uninstall) was not run
  on this host because `BoxCop 1.1.2` is actively running in
  `/Applications/BoxCop.app` and `uninstall quit: "local.sentinel.endpoint"`
  would stop it; run that cycle on a clean Mac or disposable VM
  (`docs/vm-lab.md`) where BoxCop is not already installed.
