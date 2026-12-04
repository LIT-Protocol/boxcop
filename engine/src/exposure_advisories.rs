//! Reviewed exposure snapshot. Metadata findings never authorize executable policy.

use crate::feed_advisories;
use crate::supply_chain::assess;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::LazyLock;

pub const REVIEWED_AT: &str = "2026-10-27";
pub const PHP: &str = "https://www.php.net/archive/2026.php";
pub const NODE: &str = "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases";
pub const RUBY: &str = "https://www.ruby-lang.org/en/news/2026/10/23/regexp-fixes-for-gitlab-cves/";
pub const PILLOW: &str =
    "https://github.com/python-pillow/Pillow/security/advisories/GHSA-5x8w-8jj5-q52h";
pub const WASM: &str = "https://github.com/bytecodealliance/wasmtime/security/advisories/";
pub const POPCORN: &str =
    "https://labs.eye.security/cve-2026-30612-a-vulnerability-in-time4popcorn-popcorntime/";
pub const BROTLI: &str = "https://github.com/google/brotli/releases/tag/v1.2.1";
pub const CHROME: &str =
    "https://chromereleases.googleblog.com/2026/10/stable-channel-update-for-desktop_02107719452.html";
pub const CHROME_NOVEMBER: &str =
    "https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop.html";
pub const ELECTRUM: &str =
    "https://github.com/spesmilo/electrum/security/advisories/GHSA-6jp4-8v48-cc5v";
pub const MOZILLA: &str = "https://www.mozilla.org/en-US/security/advisories/";

static SEP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.]+").unwrap());

pub fn numeric(value: &str, parts: usize) -> Option<Vec<u32>> {
    feed_advisories::numeric(value, parts)
}

pub fn numeric3(value: &str) -> Option<(u32, u32, u32)> {
    let v = numeric(value, 3)?;
    Some((v[0], v[1], v[2]))
}

pub fn findings(name: &str, version: &str, architecture: &str, channel: &str) -> Vec<Value> {
    let lower = name.to_ascii_lowercase();
    if feed_advisories::is_known_name(&lower) {
        return feed_advisories::findings(&lower, version);
    }
    let normalized = SEP_RE.replace_all(&lower, "-").into_owned();
    if feed_advisories::is_known_name(&normalized) {
        return feed_advisories::findings(&normalized, version);
    }

    let mut rows: Vec<Value> = Vec::new();
    let v = numeric3(version);

    let mut add = |id: &str,
                   state: &str,
                   source: &str,
                   affected: &str,
                   fixed: &str,
                   context: &str,
                   remediation: &str,
                   platform: &str,
                   reviewed_at: &str| {
        rows.push(json!({
            "id": id,
            "state": state,
            "source": source,
            "reviewed_at": reviewed_at,
            "verification": "primary_reviewed",
            "affected_range": affected,
            "fixed_versions": fixed,
            "platform": platform,
            "prerequisites": context,
            "remediation": remediation,
            "enforcement": "finding_only",
            "backports": "Vendor backports require independent artifact/vendor verification.",
        }));
    };

    let default_platform = "macOS and other upstream platforms";

    match normalized.as_str() {
        "php" => {
            let state = match v {
                Some(ver) => match (ver.0, ver.1) {
                    (8, 2) => {
                        if ver < (8, 2, 35) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    (8, 3) => {
                        if ver < (8, 3, 36) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    (8, 4) => {
                        if ver < (8, 4, 27) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    (8, 5) => {
                        if ver < (8, 5, 12) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    _ => "unresolved",
                },
                None => "unresolved",
            };
            add(
                "php2shell",
                state,
                PHP,
                "8.2 <8.2.35; 8.3 <8.3.36; 8.4 <8.4.27; 8.5 <8.5.12",
                "8.2.35, 8.3.36, 8.4.27, 8.5.12",
                "Serving web requests; older branches and vendor backports need review.",
                "Update the runtime through its vendor and restart every web worker. Verify vendor backports separately.",
                default_platform,
                REVIEWED_AT,
            );
            add(
                "php-session-upload-configuration",
                "configuration_review",
                PHP,
                "Configuration-dependent; exact deployed behavior unknown",
                "No fixed version asserted in this snapshot",
                "Upload progress enabled, non-php serializer configured, application switches serializer to php at runtime.",
                "Review session.upload_progress.enabled and application serializer changes. Follow the vendor mitigation and restart workers; a version check cannot verify this setting.",
                default_platform,
                REVIEWED_AT,
            );
        }
        "node" | "nodejs" => {
            let state = match v {
                Some(ver) => match ver.0 {
                    22 => {
                        if ver < (22, 23, 4) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    24 => {
                        if ver < (24, 22, 1) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    26 => {
                        if ver < (26, 12, 1) {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    _ => "unresolved",
                },
                None => "unresolved",
            };
            add(
                "node-brotli",
                state,
                NODE,
                "22.x <22.23.4; 24.x <24.22.1; 26.x <26.12.1",
                "22.23.4, 24.22.1, 26.12.1",
                "Application decompresses attacker-controlled Brotli input. Embedded decoder version is not inferred from an unrelated system library.",
                "Update Node, rebuild bundled/embedded runtimes and restart processes using the old runtime.",
                default_platform,
                REVIEWED_AT,
            );
        }
        "brotli" => {
            let state = match v {
                None => "unresolved",
                Some(ver) if ver < (1, 2, 1) => "update_available",
                Some(_) => "fixed_for_advisory",
            };
            add(
                "brotli-decoder",
                state,
                BROTLI,
                "Release 1.2.1 fixes CVE-2026-111497; lower-version/backport exposure requires vendor review",
                "1.2.1",
                "Decoding untrusted Brotli data; statically bundled copies may differ from installed package metadata.",
                "Update/rebuild applications embedding Brotli and restart them. Verify each bundled copy.",
                default_platform,
                REVIEWED_AT,
            );
        }
        "pillow" => {
            let state = match v {
                None => "unresolved",
                Some(ver) if ver > (12, 3, 0) && ver < (13, 0, 0) => "unresolved",
                Some(ver) if ver <= (12, 3, 0) => "affected_version",
                Some(_) => "fixed_for_advisory",
            };
            add(
                "pillow-fpx",
                state,
                PILLOW,
                "<=12.3.0",
                "13.0.0",
                "Opening untrusted FPX images with optional olefile installed. Exploit demonstration was Linux x86_64; no macOS exploit reproduced.",
                "Upgrade Pillow, rebuild packaged Python environments and restart consumers; verify optional olefile and untrusted-image exposure.",
                default_platform,
                REVIEWED_AT,
            );
        }
        "ruby" => {
            for (suffix, patch) in [
                ("regexp-double-free", 0u32),
                ("regexp-size-overflow", 8),
                ("regexp-repeat-overflow", 9),
            ] {
                let state = match v {
                    Some(ver) => match (ver.0, ver.1) {
                        (4, 0) => {
                            if ver < (4, 0, patch) {
                                "affected_version"
                            } else {
                                "fixed_for_advisory"
                            }
                        }
                        (3, 4) => {
                            if ver < (3, 4, 12) {
                                "affected_version"
                            } else {
                                "fixed_for_advisory"
                            }
                        }
                        (3, 3) => {
                            if ver < (3, 3, 13) {
                                "affected_version"
                            } else {
                                "fixed_for_advisory"
                            }
                        }
                        _ => "unresolved",
                    },
                    None => "unresolved",
                };
                add(
                    &format!("ruby-{suffix}"),
                    state,
                    RUBY,
                    &format!("4.0 <4.0.{patch}; 3.4 <3.4.12; 3.3 <3.3.13"),
                    &format!("4.0.{patch}, 3.4.12, 3.3.13"),
                    "Compiling attacker-controlled regular expressions; timeout alone does not prevent compiler corruption.",
                    "Update Ruby to a release containing all fixes and restart applications. Review vendor-patched embedded Ruby separately.",
                    default_platform,
                    REVIEWED_AT,
                );
            }
        }
        "wasmtime" | "wasmtime-cli" => {
            let ssa_state = match v {
                None => "unresolved",
                Some(ver) if ver < (36, 0, 19) || ((37, 0, 0)..(43, 0, 0)).contains(&ver) => {
                    "affected_version"
                }
                Some(_) => "fixed_for_advisory",
            };
            add(
                "wasmtime-ssa",
                ssa_state,
                &format!("{WASM}GHSA-897f-g5gm-fmxm"),
                "<36.0.19; >=37.0.0 <43.0.0",
                "36.0.19; 43.0.0+",
                "Cranelift backend compiles untrusted Wasm modules; all architectures.",
                "Update Wasmtime and rebuild embedding applications. Restart engines and regenerate compiled module caches.",
                default_platform,
                REVIEWED_AT,
            );
            let arm_state = match v {
                None => "unresolved",
                Some(_) if !matches!(architecture, "arm64" | "aarch64" | "x86_64") => "unresolved",
                Some(_) if architecture == "x86_64" => "not_applicable_architecture",
                Some(ver)
                    if ver < (36, 0, 19)
                        || ((37, 0, 0)..(48, 0, 7)).contains(&ver)
                        || ((49, 0, 0)..(49, 0, 4)).contains(&ver) =>
                {
                    "affected_version"
                }
                Some(_) => "fixed_for_advisory",
            };
            add(
                "wasmtime-arm64-branch",
                arm_state,
                &format!("{WASM}GHSA-mghf-wjfp-p5xm"),
                "<36.0.19; >=37.0.0 <48.0.7; >=49.0.0 <49.0.4",
                "36.0.19, 48.0.7, 49.0.4",
                "Cranelift on aarch64 compiling untrusted Wasm; a host architecture alone does not verify an embedded binary architecture.",
                "Update/rebuild the ARM64 engine, restart consumers and regenerate compiled caches.",
                "aarch64 / ARM64",
                REVIEWED_AT,
            );
        }
        "electrum" => {
            let state = match v {
                None => "unresolved",
                Some(ver) if ver < (4, 8, 3) => "affected_version",
                Some(_) => "fixed_for_advisory",
            };
            add(
                "electrum-rbf",
                state,
                ELECTRUM,
                "<4.8.3",
                "4.8.3",
                "Untrusted server substitutes an unconfirmed transaction; user signs a fee bump.",
                "Update and relaunch Electrum; independently verify output addresses and amounts before signing. Clipboard protection does not validate transactions.",
                default_platform,
                REVIEWED_AT,
            );
        }
        "chrome" => {
            let v4 = numeric(version, 4).map(|parts| (parts[0], parts[1], parts[2], parts[3]));
            let oct_state = match v4 {
                None => "unresolved",
                Some(ver) if ver < (156, 0, 8078, 79) => "update_available",
                Some(_) => "fixed_for_advisory",
            };
            add(
                "chrome-october-update",
                oct_state,
                CHROME,
                "Earlier stable builds require update review; not every CVE affects every earlier version",
                "156.0.8078.79/.80 on Mac",
                "Browser processes may still run old code after an on-disk update.",
                "Update Chrome and fully relaunch it; verify the running build.",
                "macOS stable channel",
                "2026-11-03",
            );
            let nov_state = match v4 {
                None => "unresolved",
                Some(ver) if ver < (157, 0, 8103, 38) => "update_available",
                Some(_) => "fixed_for_advisory",
            };
            add(
                "chrome-november-update",
                nov_state,
                CHROME_NOVEMBER,
                "Earlier stable builds require update review; no per-CVE affected range inferred",
                "157.0.8103.38/.39 on Mac",
                "November stable release; on-disk metadata does not establish the running browser build.",
                "Update Chrome and fully relaunch it. Chromium/Electron copies in other apps require their own vendor fixes.",
                "macOS stable channel",
                "2026-11-04",
            );
        }
        "firefox" => {
            let vfire = v.or_else(|| numeric(version, 2).map(|p| (p[0], p[1], 0)));
            let (fixed, advisory) = if channel == "release" {
                ((159, 0, 0), "mfsa2026-118/")
            } else if matches!(vfire, Some((115, _, _))) {
                ((115, 44, 0), "mfsa2026-119/")
            } else {
                ((153, 6, 0), "mfsa2026-120/")
            };
            let state = match vfire {
                None => "unresolved",
                Some(_) if !matches!(channel, "release" | "esr") => "unresolved",
                Some(ver) if channel == "esr" && !matches!(ver.0, 115 | 153) => "unresolved",
                Some(ver) if ver < fixed => "update_available",
                Some(_) => "fixed_for_advisory",
            };
            add(
                "firefox-october-update",
                state,
                &format!("{MOZILLA}{advisory}"),
                "Earlier releases in the verified release/ESR channel require review",
                &format!("{}.{}.{}", fixed.0, fixed.1, fixed.2),
                "Release versus ESR channel must be verified; on-disk version does not establish running code.",
                "Use the browser updater for the correct channel and fully relaunch Firefox.",
                default_platform,
                REVIEWED_AT,
            );
        }
        "time4popcorn-helper" | "time4popcorn" => {
            add(
                "time4popcorn-updater",
                if normalized.ends_with("helper") {
                    "helper_review"
                } else {
                    "identity_review"
                },
                POPCORN,
                "Abandoned Time4Popcorn fork; unrelated modern Popcorn Time software is excluded",
                "No fixed abandoned release",
                "PT.updd is a root updater. File/name presence alone does not prove its provenance or running state.",
                "Verify the helper and launch daemon, disable the abandoned updater using the researcher guidance, and remove the abandoned app. Root helper activity is outside normal-user enforcement.",
                "macOS",
                REVIEWED_AT,
            );
        }
        _ => {
            if let Some(m) = assess(&normalized, version, None) {
                add(
                    &m.policy,
                    "affected_version",
                    &m.source,
                    "Exact reviewed malicious distribution",
                    "Choose a reviewed replacement",
                    &m.reason,
                    "Replace the distribution and investigate previous execution; rotate exposed credentials if needed.",
                    default_platform,
                    REVIEWED_AT,
                );
            }
        }
    }

    rows
}
