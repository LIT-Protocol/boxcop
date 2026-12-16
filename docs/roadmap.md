# Roadmap

This roadmap describes the next steps for BoxCop. [layers.md](layers.md)
describes the current state of each layer, [threat-model.md](threat-model.md)
describes the trust boundaries, and [security-audit.md](security-audit.md)
tracks open security and engineering findings.

**Priority order:** distinctive prevention, then developer experience, then
broader ecosystem coverage, then optional team workflows.

## Steps

1. **Generalize containment.** Give `--contain` the write allowlist install
   scripts now have, report sandbox write denials, and
   extend automatic containment beyond npm install scripts to pnpm, Yarn, Bun,
   Python installers, agent-written scripts, downloaded executables, and MCP
   servers. Use sandbox-runtime and nono as the reference for scope.
2. **Finish the install gate.** Minimum release age for PyPI (npm has it,
   opt-in), first-class app routing for pip, uv, Yarn, Bun, and Cargo, two-source
   corroboration / top-package safeguards, wider skill checks, and local
   discovery of MCP servers.
3. **Expand Endpoint Security coverage.** Validate the rename, link, clone,
   copyfile and exchangedata hooks and live interactive workflows across all
   recognized agents against a signed extension; mute uninteresting system
   paths/processes; add execution and persistence protection (`AUTH_EXEC`, shell
   profiles, `LaunchAgents`); show denials in Events and `BoxCop --status`.
4. **Strengthen outbound control.** Per-app rules
   keyed to code-signing identity, out-of-band threat-list updates between app
   releases, and restricting connection-history reads to the signed app.
5. **Broaden machine health.** General OSV vulnerability matching alongside
   reviewed advisories, embedded Electron/Chromium/Tauri runtime checks, and a
   local plaintext-secret scan.
6. **Local hardening & publisher integrity.** Replace fixed unauthenticated
   localhost ports (`8794`/`8795`) with authenticated or ephemeral bindings, and
   hash-chain unsigned publisher cache state on `package-feed-v2` against the
   last signed feed.
7. **Optional team workflows**, if enough individual users and teams ask for it:
   shared policy bundles and allowlists, lightweight posture visibility, and
   audit export designed for high-trust engineering teams (not invasive MDM).
   BoxCop has none of this today; individual use stays free and GPL-3.0.

## Owed on what exists

- Run install script protection in a signed build at scale, verify its
  per-package host list, and test more escape routes.
- Give BoxCop its own bundle identifiers and provisioning profiles. It currently
  keeps `local.sentinel.endpoint` because the approved Developer ID and Endpoint
  Security profiles are bound to it.
- Reproducible demo scripts for each layer alongside the built-in
  `npm install boxcop-test-malware` check.

## Risks

- **Scope.** Four core layers plus an Endpoint Security beta is a lot. Integration quality and staying out of the
  developer's way matter more than layer count.
- **Maintenance load.** We own every layer, and package managers and coding
  agents keep moving.
- **Porting carelessly.** BoxCop is GPL-3.0-or-later. Copying source from an
  AGPL or source-available tool would put terms on our code that the GPL does
  not allow. See the porting rule in [layers.md](layers.md).
- **Deprecated OS primitives.** Seatbelt (`sandbox-exec`) is deprecated by
  Apple; Endpoint Security covers file/exec boundaries, while network
  containment needs a long-term path if Seatbelt is eventually removed.
- **Trust.** A security app that touches networking and package managers can
  break workflows or add vulnerabilities of its own. Every new egress path or
  relaxation must stay reviewable and tested.

## Decision rule

Before building a feature, ask whether it prevents a meaningful risk, helps
someone understand or fix one, or makes existing protection much easier to use.
Before designing a protection from scratch, check how open-source reference
tools solve it. Do not advertise what does not work yet.
