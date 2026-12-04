## What this changes

<!-- The problem, and how BoxCop behaves after this change. -->

## How it was checked

<!-- Commands you ran and what you saw. Say which checks you could not run. -->

- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`
- [ ] `swift test --package-path desktop/macos` (if Swift changed)
- [ ] `.venv/bin/python -m pytest -q tests` (if scripts, packaging or networking changed)
- [ ] Docs updated where behavior or coverage changed

## Protection boundary

- [ ] This does not add a network connection, **or** `docs/network-egress.md` and `tests/test_network_egress.py` are updated and the new connection is described above
- [ ] This does not weaken a block, **or** the reason is explained above
