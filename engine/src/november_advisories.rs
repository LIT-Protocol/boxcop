//! November feed additions: local metadata advice, never execution policy.

use crate::feed_advisories::AdvisorySpec;
use regex::Regex;
use std::sync::LazyLock;

pub const REVIEWED_AT: &str = "2026-11-04";
pub const BETTER_AUTH: &str =
    "https://github.com/better-auth/better-auth/security/advisories/GHSA-4wq4-2ppv-q3hg";

pub const NPM_PACKAGES: &[&str] = &["@better-auth/expo", "better-auth", "node-red"];
pub const HOMEBREW_PACKAGES: &[&str] = &["freerdp", "tailscale", "headscale"];
pub const APP_PACKAGES: &[&str] = &["tailscale", "teamviewer"];

pub fn is_known_name(name: &str) -> bool {
    NPM_PACKAGES.contains(&name)
        || HOMEBREW_PACKAGES.contains(&name)
        || APP_PACKAGES.contains(&name)
}

pub fn advisory_spec(product: &str) -> Option<AdvisorySpec> {
    Some(match product {
        "@better-auth/expo" => AdvisorySpec {
            id: "better-auth-expo-signing",
            source: BETTER_AUTH,
            affected_range: ">=1.4.0-beta.6 <1.7.16; >=1.8.0-beta.0 <1.8.0-beta.5",
            fixed_versions: "1.7.16; 1.8.0-beta.5",
            prerequisites: "Server registers expo(); cookie-cache impersonation and wildcard origins have additional settings. Package presence does not establish plugin registration.",
            remediation: "Update both @better-auth/expo and better-auth, redeploy and rotate the application secret if the endpoint was reachable. Old signatures survive a package update.",
        },
        "better-auth" => AdvisorySpec {
            id: "better-auth-core-expo-review",
            source: BETTER_AUTH,
            affected_range: "<1.7.16; >=1.8.0-beta.0 <1.8.0-beta.5",
            fixed_versions: "1.7.16; 1.8.0-beta.5",
            prerequisites: "Expo server plugin must be registered for the signing endpoint. Core package metadata alone does not establish that prerequisite or the companion package version.",
            remediation: "Update both better-auth and @better-auth/expo, redeploy and rotate the application secret if the endpoint was reachable. Verify plugin registration and trusted origins.",
        },
        "freerdp" => AdvisorySpec {
            id: "freerdp-security-update",
            source: "https://github.com/FreeRDP/FreeRDP/releases/tag/3.32.2",
            affected_range: "Earlier 3.x builds require update review; individual advisories have different prerequisites",
            fixed_versions: "3.32.2",
            prerequisites: "Client, server and proxy features process untrusted RDP traffic. A Homebrew receipt cannot identify every embedded library or verify certificate settings.",
            remediation: "Update FreeRDP, rebuild embedding clients and restart sessions/services. Check the individual release advisories for enabled features and vendor backports.",
        },
        "node-red" => AdvisorySpec {
            id: "node-red-admin-auth-review",
            source: "https://nodered.org/docs/user-guide/runtime/securing-node-red",
            affected_range: "Configuration-dependent at any package version",
            fixed_versions: "No npm version establishes adminAuth or network isolation",
            prerequisites: "The editor/admin API permits flow deployment unless secured. Siemens CVE-2026-58115 concerns Industrial OS devices; V4.3.4-1 is not an npm Node-RED fix version.",
            remediation: "Verify adminAuth and network access restrictions in the running service; review unexpected flows. Secure HTTP nodes separately. No settings.js is executed or treated as proof of runtime configuration.",
        },
        "tailscale" => AdvisorySpec {
            id: "tailscale-ssh-serve-update",
            source: "https://tailscale.com/security-bulletins",
            affected_range: "Earlier 1.x releases require review against TS-2026-014 through TS-2026-017",
            fixed_versions: "1.104.4",
            prerequisites: "SSH forwarding/session handling and Serve have distinct configuration and platform prerequisites. App presence does not prove SSH server support or active Serve configuration.",
            remediation: "Update and restart affected Tailscale nodes; review SSH/Serve settings. This baseline does not resolve every Tailworm report or patch a Headscale server.",
        },
        "headscale" => AdvisorySpec {
            id: "headscale-tailworm-update",
            source: "https://github.com/juanfont/headscale/releases/tag/v0.29.7",
            affected_range: "Earlier 0.29.x releases require update review",
            fixed_versions: "0.29.7",
            prerequisites: "Headscale control-server release fixes; installed metadata does not verify a running server or node versions.",
            remediation: "Update and restart Headscale, and independently update Tailscale nodes to 1.104.4 or newer. A server update does not apply node SSH fixes.",
        },
        "teamviewer" => AdvisorySpec {
            id: "teamviewer-macos-client-update",
            source: "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1011/",
            affected_range: "macOS 15.x before 15.83; 14.7 before 14.7.48868; 13.2 before 13.2.154007",
            fixed_versions: "15.83; 14.7.48868; 13.2.154007 (macOS)",
            prerequisites: "TV-2026-1011: remote-session/recording decoder issues and local privileged-helper race. Full Client and Host differ; Remote Management add-ons are separately versioned.",
            remediation: "Update the macOS Full Client/Host and relaunch. Verify Remote Management add-ons against TV-2026-1012 separately; Windows legacy builds do not establish a macOS fix.",
        },
        _ => return None,
    })
}

static VER3_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$").unwrap());
static BETA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^1\.(4|8)\.0-beta\.(0|[1-9][0-9]{0,4})$").unwrap());
static TV15_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^15\.[0-9]{1,6}$").unwrap());

fn parse_dot_u32(version: &str) -> Option<Vec<u32>> {
    version
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()
}

pub fn states(name: &str, version: &str) -> (&'static str, &'static str) {
    let product: &'static str = match name {
        "@better-auth/expo" => "@better-auth/expo",
        "better-auth" => "better-auth",
        "freerdp" => "freerdp",
        "node-red" => "node-red",
        "tailscale" => "tailscale",
        "headscale" => "headscale",
        _ => "teamviewer",
    };
    let mut state = "unresolved";
    let mut v: Option<(u32, u32, u32)> = if VER3_RE.is_match(version) {
        parse_dot_u32(version).and_then(|p| match p.as_slice() {
            &[a, b, c] => Some((a, b, c)),
            _ => None,
        })
    } else {
        None
    };

    if matches!(name, "@better-auth/expo" | "better-auth") {
        if let Some(ver) = v {
            if ver.0 == 1 {
                if (name == "better-auth" || ver >= (1, 4, 0)) && ver < (1, 7, 16) {
                    state = "affected_version";
                } else if (ver.0, ver.1) == (1, 7) && ver >= (1, 7, 16) {
                    state = "fixed_for_advisory";
                }
            }
        }
        if let Some(caps) = BETA_RE.captures(version) {
            if let (Ok(minor), Ok(number)) = (caps[1].parse::<u32>(), caps[2].parse::<u32>()) {
                if minor == 8 {
                    state = if number < 5 {
                        "affected_version"
                    } else {
                        "fixed_for_advisory"
                    };
                } else if name == "better-auth" || number >= 6 {
                    state = "affected_version";
                }
            }
        }
    } else if name == "node-red" {
        state = "configuration_review";
    } else if matches!(name, "freerdp" | "tailscale" | "headscale") {
        if let Some(ver) = v {
            let matched = match name {
                "freerdp" if ver.0 == 3 => Some((3, 32, 2)),
                "tailscale" if ver.0 == 1 => Some((1, 104, 4)),
                "headscale" if (ver.0, ver.1) == (0, 29) => Some((0, 29, 7)),
                _ => None,
            };
            if let Some(fix) = matched {
                state = if ver < fix {
                    "update_available"
                } else {
                    "fixed_for_advisory"
                };
            }
        }
    } else if name == "teamviewer" {
        if TV15_RE.is_match(version) {
            if let Some(parts) = parse_dot_u32(version) {
                if let [a, b] = *parts.as_slice() {
                    v = Some((a, b, 0));
                }
            }
        }
        if let Some(ver) = v {
            let fix = if ver.0 == 15 {
                Some((15, 83, 0))
            } else {
                match (ver.0, ver.1) {
                    (14, 7) => Some((14, 7, 48868)),
                    (13, 2) => Some((13, 2, 154007)),
                    _ => None,
                }
            };
            if let Some(f) = fix {
                state = if ver < f {
                    "update_available"
                } else {
                    "fixed_for_advisory"
                };
            }
        }
    }

    (product, state)
}
