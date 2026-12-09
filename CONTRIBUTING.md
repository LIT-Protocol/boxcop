# Contributing to BoxCop

BoxCop is a public good: free software, built in the open, for anyone whose Mac
runs code they did not write. Contributions are welcome, from a typo fix to a
new protection layer.

**If BoxCop bothers you, that is a bug.** It is designed to stay out of your
way. If it slowed an install, blocked something legitimate, asked for something
it should not need, or used more of your machine than it should, open an issue
or send a pull request that fixes it.

## Good places to start

- A false block or a missed threat you ran into. Reproduce it with an inert
  fixture and add it as a test.
- Any item under "Threat model, security audit, and suggested contributions" in
  the [README](README.md), or under "Open findings" in the
  [security audit](docs/security-audit.md).
- Coverage for a package manager or agent BoxCop does not handle yet (pip, uv,
  pnpm, Yarn, Bun). See the [roadmap](docs/roadmap.md) and
  [threat model](docs/threat-model.md).
- Performance: anything on the path of an install or a network flow.
- Documentation that was unclear when you first read it.

For a larger change, open an issue first so we can agree on the scope and on
where the protection boundary sits before you write the code.

## Setup

You need macOS 14 or later on Apple silicon, Xcode Command Line Tools, Rust
(stable, with `rustfmt` and `clippy`) and Python 3.12. The Rust engine and tools
also build and test on Linux.

```sh
git clone https://github.com/LIT-Protocol/boxcop.git
cd boxcop
python3.12 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt
```

## Checks

CI runs these on every pull request, including pull requests from forks. No
secrets are needed.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check                                   # advisories and licenses; needs cargo-deny
swift test --package-path desktop/macos
cargo build --locked --bin boxcop-engine && .venv/bin/python -m pytest -q tests
```

To run the app, build the unsigned development profile. It has every layer
except outbound control and credential protection, which need Apple-approved
entitlements and a Developer ID:

```sh
python3.12 desktop/macos/scripts/build_app.py --profile limited-development --output /tmp/boxcop-dev
```

Test anything that changes system state (network extension, `~/.npmrc` routing,
agent configuration) in a disposable macOS VM. See the [VM guide](docs/vm-lab.md).

## Rules that keep BoxCop trustworthy

- **No phoning home.** No telemetry, analytics, crash upload or account, ever.
  A change that adds a network connection must update
  [docs/network-egress.md](docs/network-egress.md) and
  `tests/test_network_egress.py`, and say in the pull request what is sent and
  what triggers it. CI fails otherwise.
- **Claims match tests.** Do not document protection that is not tested. When
  coverage changes, update the limits in the README and the layer docs in the
  same pull request.
- **Fail safely.** Enforcement must not silently fail open, and BoxCop must not
  break the machine when one of its own parts is down. Say which way each new
  failure goes.
- **Models never loosen policy.** Model output may add caution. It must never
  bypass or weaken a deterministic block.
- **Stay small.** Think hard before adding a dependency or a background task.
  New crates must pass `cargo deny check`.
- **Inert fixtures only.** No live malware, real credentials, signing keys,
  tokens or private logs in commits, issues or tests.
- Add a regression test with every fix, and keep pull requests focused.

## Reporting bugs

Use the issue forms. Include your macOS version, the BoxCop version and build
profile, which protections are on, and steps to reproduce. Remove credentials,
personal paths and sensitive event data first.

Security vulnerabilities go through private reporting, not public issues. See
[SECURITY.md](SECURITY.md).

## License

BoxCop is licensed under the [GNU General Public License v3.0 or later](LICENSE).
By contributing you agree that your contribution is licensed under the same
terms. There is no contributor license agreement; you keep your copyright.

Code adapted from other projects must be under a GPL-compatible license (MIT,
BSD, Apache-2.0, GPL-3.0) and keep its attribution. Do not copy from AGPL or
source-available projects; see the porting rule in [docs/layers.md](docs/layers.md).
