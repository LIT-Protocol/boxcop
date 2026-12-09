# Homebrew Cask for BoxCop

This directory holds the Homebrew cask definition for BoxCop (`Casks/boxcop.rb`)
and a deterministic renderer (`render_cask.py`) for updating it from a GitHub
release's `SHA256SUMS` file.

## User install commands (once the tap repository is published)

Create a public GitHub repository named `LIT-Protocol/homebrew-tap` containing
`Casks/boxcop.rb`. Users on Apple silicon Macs running macOS 14 or later can
then install BoxCop with:

```sh
brew tap lit-protocol/tap
brew install --cask boxcop
```

Or in one command:

```sh
brew install --cask lit-protocol/tap/boxcop
```

*(Note: newer Homebrew versions may prompt you to trust a third-party tap first
with `brew trust lit-protocol/tap`.)*

### Upgrade and uninstall

- **In-app updates:** BoxCop includes Ed25519-signed Sparkle updates
  (`auto_updates true`), so `brew upgrade` leaves in-app updates alone unless
  `--greedy` is passed.
- **Uninstall (preserves user data):** Before uninstalling, open **BoxCop →
  Settings → Remove BoxCop's integrations** so `~/.npmrc`, agent hooks, and the
  macOS network filter are cleanly restored, then run:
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

After `.github/workflows/release.yml` publishes `v<VERSION>`, download its
`SHA256SUMS` asset and regenerate `Casks/boxcop.rb`:

```sh
curl -fsSL "https://github.com/LIT-Protocol/boxcop/releases/download/v1.1.1/SHA256SUMS" -o /tmp/SHA256SUMS
python3.12 packaging/homebrew/render_cask.py --version 1.1.1 --checksums /tmp/SHA256SUMS
```

Copy the updated `packaging/homebrew/Casks/boxcop.rb` to `Casks/boxcop.rb` in
`LIT-Protocol/homebrew-tap` and push.

## Verification notes (`v1.1.1`)

Validated on Apple Silicon macOS (`arm64`) against tagged release `v1.1.1`
(`BoxCop-1.1.1-arm64.dmg`, SHA-256
`43c61bd7a505df273736fa7adda385085ba0893bf637ea10acd9ea9978989821`):

- `brew style lit-protocol/tap`: 0 offenses
- `brew audit --cask --strict --online lit-protocol/tap/boxcop`: passed
  (downloaded, checksum-verified, and extracted `BoxCop-1.1.1-arm64.dmg`)
- `brew livecheck --cask lit-protocol/tap/boxcop`: `boxcop: 1.1.1 ==> 1.1.1`
- `brew info --cask lit-protocol/tap/boxcop`: `arm64 architecture ✔, macOS >= 14 ✔`
- Extracted `BoxCop.app` verified with `codesign --verify --deep --strict`,
  `spctl --assess --type execute -vv` (`source=Notarized Developer ID`),
  `BoxCop --check-updater-startup` (`UPDATER_STARTUP_PASS`), and
  `BoxCop --status --json`.
- Clean full-cycle `brew install` / GUI launch / `brew uninstall` (confirming
  `~/Library/Application Support/BoxCop` persists across uninstall) should be
  run on a clean Mac or disposable VM (`docs/vm-lab.md`) where BoxCop is not
  already installed in `/Applications/BoxCop.app`.
