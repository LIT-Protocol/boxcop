//! Reviewed advisory identities for local feed review (remaining set), finding-only.

use regex::Regex;
use std::sync::LazyLock;

pub const CF: &str = "https://blog.cloudflare.com/emudhra-certificate-compromise/";
pub const EMBRACE: &str =
    "https://forever.security/blog/embrace-hacking-5-ai-assistants-embedded-browsers-technical";

pub const HOMEBREW_PACKAGES: &[&str] = &["cloudflared"];
pub const APP_PACKAGES: &[&str] = &[
    "cloudflare-warp",
    "cursor-browser",
    "vscode-browser",
    "claude-browser",
    "codex-browser",
];
pub const SOURCE_PACKAGES: &[&str] = &["goahead"];
pub const GO_PACKAGES: &[&str] = &[
    "github.com/labstack/echo/v4",
    "github.com/labstack/echo/v5",
];
pub const IMAGE_PACKAGES: &[&str] = &[
    "kubeflow-frontend",
    "postiz",
    "rancher",
    "fleet",
    "zitadel",
];

pub fn is_known_name(name: &str) -> bool {
    HOMEBREW_PACKAGES.contains(&name)
        || APP_PACKAGES.contains(&name)
        || SOURCE_PACKAGES.contains(&name)
        || GO_PACKAGES.contains(&name)
        || IMAGE_PACKAGES.contains(&name)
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
        "echo" => (
            "echo-proxy-websocket-auth",
            "https://github.com/labstack/echo/security/advisories/GHSA-cxf3-9h37-7rr8",
            "v4 >=4.0.0 <4.16.1; v5 >=5.0.0 <5.4.1",
            "4.16.1; 5.4.1",
            "Proxy middleware, rejected upgrade with a persistent upstream connection, and route-only authorization. go.mod is a dependency declaration, not a built binary inventory.",
            "Update the matching Echo module and rebuild/redeploy. Verify selected modules, workspace overrides and upstream authorization independently.",
        ),
        "goahead" => (
            "goahead-october-update",
            "https://github.com/embedthis/goahead/releases/tag/v6.1.1",
            "6.x before 6.1.1 requires update review",
            "6.1.1",
            "Eleven fixes with distinct TLS, authentication and CGI prerequisites. Source metadata does not identify firmware or a running server.",
            "Update GoAhead, rebuild consumers and obtain firmware from device manufacturers. Check TLS backend and enabled features; a local checkout does not patch devices.",
        ),
        "kubeflow-frontend" => (
            "kubeflow-volume-artifact-traversal",
            "https://github.com/kubeflow/pipelines/security/advisories/GHSA-2fg9-fx2f-439r",
            "<=2.17.3",
            "2.18.0",
            "Reachable volume artifact handler and a mounted volume; authentication/namespace requirements depend on deployment. This finding covers CVE-2026-118758, not every companion advisory.",
            "Upgrade the frontend and artifact-serving components to the reviewed release, redeploy, verify authentication and review companion advisories. Image tags are desired state, not proof of deployed bytes.",
        ),
        "postiz" => (
            "postiz-october-update",
            "https://github.com/gitroomhq/postiz-app/releases/tag/v2.25.3",
            "Earlier 2.x releases require update review",
            "2.25.3",
            "Self-hosted Postiz token signing and media handling; registered-user access. The repository package.json version is not the product release.",
            "Upgrade and redeploy Postiz, investigate previous exposure and rotate potentially exposed secrets. Verify image identity and running pods independently.",
        ),
        "rancher" => (
            "rancher-october-update",
            "https://documentation.suse.com/cloudnative/rancher-manager/v2.15/en/security/cves.html",
            "Reviewed 2.11–2.15 branches below October baselines",
            "2.11.19; 2.12.15; 2.13.11; 2.14.7; 2.15.3",
            "Management cluster authorization and proxy issues. Fleet is separately versioned; a Rancher image tag does not prove Fleet is patched.",
            "Upgrade Rancher and the corresponding Fleet release, redeploy, and review management-cluster secrets/roles for compromise.",
        ),
        "fleet" => (
            "fleet-october-update",
            "https://documentation.suse.com/cloudnative/rancher-manager/v2.15/en/security/cves.html",
            "Reviewed 0.13–0.16 branches below October baselines",
            "0.13.17; 0.14.12; 0.15.8; 0.16.3",
            "Fleet controller privileges and cluster registration; controller image references do not verify running cluster state or agent images.",
            "Upgrade Fleet with the supported Rancher release; verify controller rollout, cluster credentials and tenant isolation.",
        ),
        "zitadel" => (
            "zitadel-login-v2-review",
            "https://github.com/zitadel/zitadel/security/advisories/GHSA-qj3q-235g-qr6w",
            "3.0.0–3.4.15 device authorization; 4.0.0–<4.19.5 Login V2",
            "4.19.5; no 3.x fixed baseline encoded",
            "Login V2 host headers, initial credentials and device authorization have distinct prerequisites. Container configuration and actual login service versions remain unverified.",
            "Update ZITADEL and Login V2 components, verify proxy header handling and redeploy. Review account changes and revoke suspect sessions.",
        ),
        "cloudflared" => (
            "cloudflared-emudhra-update",
            CF,
            "Reviewed 2026.x releases before 2026.10.2 require update",
            "2026.10.2",
            "cloudflared certificate verification only; unrelated OS, browser, mTLS and custom trust stores are not checked.",
            "Upgrade and restart cloudflared, rebuild container images and verify the actual application TLS path. Do not disable certificate verification.",
        ),
        "cloudflare-warp" => (
            "warp-emudhra-update",
            CF,
            "Reviewed 2026.x macOS releases before 2026.8.2115.0 require update",
            "2026.8.2115.0",
            "Cloudflare macOS client update baseline only; installation does not establish active Gateway routing or system-wide certificate distrust.",
            "Update and restart the Cloudflare client, verify intended routing and review each custom trust store separately. Do not disable TLS verification.",
        ),
        "embedded-browser" => (
            "embedded-browser-security-review",
            EMBRACE,
            "Installed implicated app; exact embedded-browser patch status unverified",
            "Verify vendor build; no desktop-version cutoff encoded",
            "EMBRACE reports distinct browser bridge, local-file and address-spoofing issues. App presence is not evidence of exploitability or enabled browser features.",
            "Verify the current vendor fix for the embedded browser; avoid untrusted local HTML previews and pages until verified. Agent command hooks do not mediate all browser file access or navigation.",
        ),
        _ => return None,
    })
}

static VER3_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$").unwrap());
static WARP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^2026\.[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$").unwrap());

pub fn states(name: &str, version: &str) -> (&'static str, &'static str) {
    let product: &'static str = if name.starts_with("github.com/labstack/echo/") {
        "echo"
    } else if name.ends_with("-browser") {
        "embedded-browser"
    } else {
        match name {
            "goahead" => "goahead",
            "kubeflow-frontend" => "kubeflow-frontend",
            "postiz" => "postiz",
            "rancher" => "rancher",
            "fleet" => "fleet",
            "zitadel" => "zitadel",
            "cloudflared" => "cloudflared",
            "cloudflare-warp" => "cloudflare-warp",
            _ => "embedded-browser",
        }
    };
    let mut state = "unresolved";
    let v: Option<(u32, u32, u32)> = if VER3_RE.is_match(version) {
        let mut it = version.split('.').map(|s| s.parse::<u32>().unwrap());
        Some((it.next().unwrap(), it.next().unwrap(), it.next().unwrap()))
    } else {
        None
    };

    if product == "echo" {
        let (major, fix) = if name.ends_with("/v4") {
            (4, (4, 16, 1))
        } else {
            (5, (5, 4, 1))
        };
        if let Some(ver) = v {
            if ver.0 == major {
                state = if ver < fix {
                    "affected_version"
                } else {
                    "fixed_for_advisory"
                };
            }
        }
    } else if name == "kubeflow-frontend" {
        if let Some(ver) = v {
            if ver.0 == 2 {
                if ver <= (2, 17, 3) {
                    state = "affected_version";
                } else if ver >= (2, 18, 0) {
                    state = "fixed_for_advisory";
                }
            }
        }
    } else if name == "zitadel" {
        if let Some(ver) = v {
            if ((3, 0, 0)..=(3, 4, 15)).contains(&ver) || ((4, 0, 0)..(4, 19, 5)).contains(&ver) {
                state = "affected_version";
            } else if ver.0 == 4 && ver >= (4, 19, 5) {
                state = "fixed_for_advisory";
            }
        }
    } else if name == "rancher" {
        if let Some(ver) = v {
            let fix = match (ver.0, ver.1) {
                (2, 11) => Some((2, 11, 19)),
                (2, 12) => Some((2, 12, 15)),
                (2, 13) => Some((2, 13, 11)),
                (2, 14) => Some((2, 14, 7)),
                (2, 15) => Some((2, 15, 3)),
                _ => None,
            };
            if let Some(f) = fix {
                state = if ver < f {
                    "update_available"
                } else {
                    "fixed_for_advisory"
                };
            }
        }
    } else if name == "fleet" {
        if let Some(ver) = v {
            let fix = match (ver.0, ver.1) {
                (0, 13) => Some((0, 13, 17)),
                (0, 14) => Some((0, 14, 12)),
                (0, 15) => Some((0, 15, 8)),
                (0, 16) => Some((0, 16, 3)),
                _ => None,
            };
            if let Some(f) = fix {
                state = if ver < f {
                    "update_available"
                } else {
                    "fixed_for_advisory"
                };
            }
        }
    } else if matches!(name, "postiz" | "goahead" | "cloudflared") {
        if let Some(ver) = v {
            let (major, fix) = match name {
                "postiz" => (2, (2, 25, 3)),
                "goahead" => (6, (6, 1, 1)),
                _ => (2026, (2026, 10, 2)),
            };
            if ver.0 == major {
                state = if ver < fix {
                    "update_available"
                } else {
                    "fixed_for_advisory"
                };
            }
        }
    } else if name == "cloudflare-warp" && WARP_RE.is_match(version) {
        let mut it = version.split('.').map(|s| s.parse::<u32>().unwrap());
        let v4 = (
            it.next().unwrap(),
            it.next().unwrap(),
            it.next().unwrap(),
            it.next().unwrap(),
        );
        state = if v4 < (2026, 8, 2115, 0) {
            "update_available"
        } else {
            "fixed_for_advisory"
        };
    }

    (product, state)
}
