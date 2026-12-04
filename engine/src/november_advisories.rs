//! November feed additions: local metadata advice, never execution policy.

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

pub fn advisory_spec(
    product: &str,
) -> Option<(
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
)> {
    Some(match product {
        "@better-auth/expo" => (
            "better-auth-expo-signing",
            BETTER_AUTH,
            ">=1.4.0-beta.6 <1.7.16; >=1.8.0-beta.0 <1.8.0-beta.5",
            "1.7.16; 1.8.0-beta.5",
            "Server registers expo(); cookie-cache impersonation and wildcard origins have additional settings. Package presence does not establish plugin registration.",
            "Update both @better-auth/expo and better-auth, redeploy and rotate the application secret if the endpoint was reachable. Old signatures survive a package update.",
        ),
        "better-auth" => (
            "better-auth-core-expo-review",
            BETTER_AUTH,
            "<1.7.16; >=1.8.0-beta.0 <1.8.0-beta.5",
            "1.7.16; 1.8.0-beta.5",
            "Expo server plugin must be registered for the signing endpoint. Core package metadata alone does not establish that prerequisite or the companion package version.",
            "Update both better-auth and @better-auth/expo, redeploy and rotate the application secret if the endpoint was reachable. Verify plugin registration and trusted origins.",
        ),
        "freerdp" => (
            "freerdp-security-update",
            "https://github.com/FreeRDP/FreeRDP/releases/tag/3.32.2",
            "Earlier 3.x builds require update review; individual advisories have different prerequisites",
            "3.32.2",
            "Client, server and proxy features process untrusted RDP traffic. A Homebrew receipt cannot identify every embedded library or verify certificate settings.",
            "Update FreeRDP, rebuild embedding clients and restart sessions/services. Check the individual release advisories for enabled features and vendor backports.",
        ),
        "node-red" => (
            "node-red-admin-auth-review",
            "https://nodered.org/docs/user-guide/runtime/securing-node-red",
            "Configuration-dependent at any package version",
            "No npm version establishes adminAuth or network isolation",
            "The editor/admin API permits flow deployment unless secured. Siemens CVE-2026-58115 concerns Industrial OS devices; V4.3.4-1 is not an npm Node-RED fix version.",
            "Verify adminAuth and network access restrictions in the running service; review unexpected flows. Secure HTTP nodes separately. No settings.js is executed or treated as proof of runtime configuration.",
        ),
        "tailscale" => (
            "tailscale-ssh-serve-update",
            "https://tailscale.com/security-bulletins",
            "Earlier 1.x releases require review against TS-2026-014 through TS-2026-017",
            "1.104.4",
            "SSH forwarding/session handling and Serve have distinct configuration and platform prerequisites. App presence does not prove SSH server support or active Serve configuration.",
            "Update and restart affected Tailscale nodes; review SSH/Serve settings. This baseline does not resolve every Tailworm report or patch a Headscale server.",
        ),
        "headscale" => (
            "headscale-tailworm-update",
            "https://github.com/juanfont/headscale/releases/tag/v0.29.7",
            "Earlier 0.29.x releases require update review",
            "0.29.7",
            "Headscale control-server release fixes; installed metadata does not verify a running server or node versions.",
            "Update and restart Headscale, and independently update Tailscale nodes to 1.104.4 or newer. A server update does not apply node SSH fixes.",
        ),
        "teamviewer" => (
            "teamviewer-macos-client-update",
            "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1011/",
            "macOS 15.x before 15.83; 14.7 before 14.7.48868; 13.2 before 13.2.154007",
            "15.83; 14.7.48868; 13.2.154007 (macOS)",
            "TV-2026-1011: remote-session/recording decoder issues and local privileged-helper race. Full Client and Host differ; Remote Management add-ons are separately versioned.",
            "Update the macOS Full Client/Host and relaunch. Verify Remote Management add-ons against TV-2026-1012 separately; Windows legacy builds do not establish a macOS fix.",
        ),
        _ => return None,
    })
}

static VER3_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$").unwrap());
static BETA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^1\.(4|8)\.0-beta\.(0|[1-9][0-9]{0,4})$").unwrap());
static TV15_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^15\.[0-9]{1,6}$").unwrap());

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
        let mut it = version.split('.').map(|s| s.parse::<u32>().unwrap());
        Some((it.next().unwrap(), it.next().unwrap(), it.next().unwrap()))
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
            let minor: u32 = caps[1].parse().unwrap();
            let number: u32 = caps[2].parse().unwrap();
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
            let mut it = version.split('.').map(|s| s.parse::<u32>().unwrap());
            v = Some((it.next().unwrap(), it.next().unwrap(), 0));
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
