//! Primary-reviewed local advisory checks for security-feed incidents.

use crate::{november_advisories, remaining_advisories};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::LazyLock;

pub const REVIEWED_AT: &str = "2026-11-03";

pub fn ecosystem_packages(ecosystem: &str) -> HashSet<&'static str> {
    let set: HashSet<&'static str> = match ecosystem {
        "python" => ["langflow", "lmdeploy", "sglang", "pgadmin4"]
            .into_iter()
            .collect(),
        "npm" => {
            let mut s: HashSet<&'static str> = ["next"].into_iter().collect();
            s.extend(november_advisories::NPM_PACKAGES);
            s
        }
        "homebrew" => {
            let mut s: HashSet<&'static str> = [
                "atlantis",
                "bind",
                "freeswitch",
                "bitcoin",
                "jenkins",
                "jenkins-lts",
                "epics-base",
            ]
            .into_iter()
            .collect();
            s.extend(remaining_advisories::HOMEBREW_PACKAGES);
            s.extend(november_advisories::HOMEBREW_PACKAGES);
            s
        }
        "composer" => [
            "laravel/framework",
            "drupal/core",
            "drupal/commerce",
            "magento/product-community-edition",
            "magento/product-enterprise-edition",
        ]
        .into_iter()
        .collect(),
        "maven" => [
            "com.fasterxml.jackson.core:jackson-databind",
            "tools.jackson.core:jackson-databind",
            "org.keycloak:keycloak-services",
        ]
        .into_iter()
        .collect(),
        "app" => {
            let mut s: HashSet<&'static str> = ["lm-studio"].into_iter().collect();
            s.extend(remaining_advisories::APP_PACKAGES);
            s.extend(november_advisories::APP_PACKAGES);
            s
        }
        "cask" => ["clickhouse"].into_iter().collect(),
        "cms" => ["wordpress", "avada", "richdocumentscode"]
            .into_iter()
            .collect(),
        "gitlab" => ["gitlab"].into_iter().collect(),
        "source" => remaining_advisories::SOURCE_PACKAGES
            .iter()
            .copied()
            .collect(),
        "go" => remaining_advisories::GO_PACKAGES.iter().copied().collect(),
        "image" => remaining_advisories::IMAGE_PACKAGES
            .iter()
            .copied()
            .collect(),
        _ => HashSet::new(),
    };
    set
}

static ALL_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::new();
    for eco in [
        "python", "npm", "homebrew", "composer", "maven", "app", "cask", "cms", "gitlab", "source",
        "go", "image",
    ] {
        set.extend(ecosystem_packages(eco));
    }
    set
});

pub fn is_known_name(name: &str) -> bool {
    ALL_NAMES.contains(name)
}

#[derive(Debug, Clone, Copy)]
pub struct AdvisorySpec {
    pub id: &'static str,
    pub source: &'static str,
    pub affected_range: &'static str,
    pub fixed_versions: &'static str,
    pub prerequisites: &'static str,
    pub remediation: &'static str,
}

fn advisory_spec(product: &str) -> Option<AdvisorySpec> {
    if let Some(s) = remaining_advisories::advisory_spec(product) {
        return Some(s);
    }
    if let Some(s) = november_advisories::advisory_spec(product) {
        return Some(s);
    }
    Some(match product {
        "drupal/commerce" => AdvisorySpec {
            id: "drupal-commerce-access-bypass",
            source: "https://www.drupal.org/sa-contrib-2026-254",
            affected_range: "<2.41; >=3.0.0 <3.3.13",
            fixed_versions: "2.41 (8.x-2.41); 3.3.13",
            prerequisites: "Drupal Commerce routes/entity fields; active exploitation reported by the vendor. Core Drupal updates do not replace Commerce module updates.",
            remediation: "Upgrade Commerce on the appropriate branch, redeploy and audit orders for inconsistencies. Enabled modules and remote stores are not verified.",
        },
        "magento" => AdvisorySpec {
            id: "magento-blockstrap-patch-review",
            source: "https://www.adobe.com/trust/security/products/commerce/apsb26-153.html",
            affected_range: "Supported 2.4 branches require October 2026 patch verification",
            fixed_versions: "Adobe monthly 2026-oct builds; verify isolated patches independently",
            prerequisites: "Commerce/Magento email-template directives. Isolated patches may leave the Composer product version unchanged; package metadata cannot prove patch application.",
            remediation: "Apply APSB26-153 for the exact edition/branch, verify patch provenance and redeploy. Ordinary numeric or -p versions require patch review; no fixed result is inferred.",
        },
        "epics-base" => AdvisorySpec {
            id: "epics-base-network-memory",
            source: "https://www.cisa.gov/news-events/ics-advisories/icsa-26-300-01",
            affected_range: "<=7.0.10",
            fixed_versions: "7.0.11",
            prerequisites: "EPICS control-system network message processing; local metadata does not locate controllers or verify network isolation.",
            remediation: "Update EPICS Base and rebuild/restart dependent applications; isolate control networks from untrusted access and verify deployed controllers separately.",
        },
        "lm-studio" => AdvisorySpec {
            id: "lm-studio-model-download-traversal",
            source: "https://www.vulncheck.com/advisories/lm-studio-before-0.4.22-1-path-traversal-via-model-downloader",
            affected_range: "<0.4.22+1; bare 0.4.22 has unknown build",
            fixed_versions: "0.4.22+1",
            prerequisites: "Downloading a malicious model repository can plant persistent plugin files. The exact build of bare 0.4.22 cannot be inferred from the display version.",
            remediation: "Upgrade and relaunch LM Studio, inspect unexpected plugins and investigate previous malicious model downloads. Updating alone does not remove persistence.",
        },
        "clickhouse" => AdvisorySpec {
            id: "clickhouse-server-october-update",
            source: "https://clickhouse.com/docs/resources/changelogs/security-changelog",
            affected_range: "Reviewed 26.3/26.8/26.9/26.10 branches below their fix require update review",
            fixed_versions: "26.3.62.3-lts; 26.8.36.3-lts; 26.9.27.3-stable; 26.10.3.7-stable",
            prerequisites: "ClickHouse Server with network access; a cask receipt does not prove server mode, execution or cloud exposure.",
            remediation: "Update the self-hosted server and restart. ClickHouse reports Cloud/BYOC fixed; this check only reviews local cask metadata.",
        },
        "keycloak" => AdvisorySpec {
            id: "keycloak-reset-credentials",
            source: "https://github.com/advisories/GHSA-4gv3-mc9p-5wqc",
            affected_range: ">=26.0.0 <26.4.15; >=26.5.0 <26.6.6; >=26.7.0 <26.7.2",
            fixed_versions: "26.4.15; 26.6.6; 26.7.2",
            prerequisites: "Keycloak reset-credentials flow; a keycloak-services JAR is not proof of a running controller or reachable reset route.",
            remediation: "Upgrade the upstream branch, restart and investigate account resets. Red Hat builds/backports, loaded JVMs and remote services need separate verification.",
        },
        "jackson" => AdvisorySpec {
            id: "jackson-databind-polymorphic-types",
            source: "https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-m8xf-2cr7-77ph",
            affected_range: "2.10.0–2.18.11; 2.19.0–2.21.7; 2.22.0–2.22.3; 3.0.0–3.1.7; 3.2.0–3.2.3",
            fixed_versions: "2.18.12; 2.21.8; 2.22.4; 3.1.8; 3.2.4",
            prerequisites: "Untrusted polymorphic JSON, class-name typing and available classpath gadgets. Metadata does not verify mapper configuration or loaded classes.",
            remediation: "Update the Jackson coordinate/branch, rebuild and restart consumers. Shaded/nested copies and running JVMs need separate review.",
        },
        "wordpress-july" => AdvisorySpec {
            id: "wordpress-july-sql-rce",
            source: "https://wordpress.org/news/2026/07/wordpress-7-0-2-release/",
            affected_range: "6.8.x below 6.8.6; 6.9.x below 6.9.5; 7.0.x below 7.0.2 require update review",
            fixed_versions: "6.8.6; 6.9.5; 7.0.2; stable 7.1",
            prerequisites: "Separate SQL injection and REST API issues; 6.8 is affected by the first only. Installed PHP text does not prove deployed code or request routing.",
            remediation: "Update WordPress, verify backports and deployed files. Plugins, themes, PHP runtime and server configuration need separate review.",
        },
        "wordpress-october" => AdvisorySpec {
            id: "wordpress-october-upgrade-window",
            source: "https://wordpress.org/news/2026/10/wordpress-7-1-4/",
            affected_range: "7.1.x below 7.1.4 require update review; older branch backports unverified here",
            fixed_versions: "7.1.4",
            prerequisites: "Upgrade-window execution and other October fixes have distinct prerequisites. A July-fixed installation is not necessarily October-fixed.",
            remediation: "Apply the October release or verified branch backport, verify deployed files and investigate suspicious staging-folder access.",
        },
        "avada" => AdvisorySpec {
            id: "avada-forms-security-update",
            source: "https://avada.com/blog/version-7-16-4-security-update/",
            affected_range: "Earlier 7.x versions require update review",
            fixed_versions: "7.16.4",
            prerequisites: "Avada Classic Forms uploads; a theme header cannot establish whether the theme/forms are active or uploads executable.",
            remediation: "Update Avada Classic, deploy the updated theme and investigate unexpected uploads. Child themes and unrelated themes are not identified by display name alone.",
        },
        "richdocumentscode" => AdvisorySpec {
            id: "nextcloud-builtin-code-proxy",
            source: "https://www.cve.org/CVERecord?id=CVE-2026-110447",
            affected_range: "<26.4.303",
            fixed_versions: "26.4.303",
            prerequisites: "Nextcloud richdocumentscode while CODE is stopped; standalone Collabora and richdocuments are different products. The runtime requires Linux.",
            remediation: "Update or remove richdocumentscode and investigate unexpected PHP files. Disabling the app is insufficient. Local source metadata does not inspect containers or remote servers.",
        },
        "gitlab" => AdvisorySpec {
            id: "gitlab-regexp-compiler",
            source: "https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-1-released/",
            affected_range: ">=7.0 before fixes on reviewed 18.11 and 19.0–19.5 branches",
            fixed_versions: "18.11.13; 19.0.10; 19.1.9; 19.2.9; 19.3.6; 19.4.3; 19.5.1",
            prerequisites: "Self-managed GitLab CE/EE. Source version text does not verify deployed services, bundled Ruby or a separately compiled runtime.",
            remediation: "Update GitLab and Ruby per vendor guidance, redeploy and restart. Inspect worker crashes/Org mode errors; hosted status is not inferred from local files.",
        },
        "next" => AdvisorySpec {
            id: "next-october-security-update",
            source: "https://nextjs.org/blog/nextjs-security-update-october-14-2026",
            affected_range: "15.5.x <15.5.28; 16.4.x <16.4.1 require update review",
            fixed_versions: "15.5.28; 16.4.1",
            prerequisites: "App Router cache/Server Actions features require configuration review. The SVG RCE is specific to glibc Linux, not a proven macOS exploit.",
            remediation: "Upgrade Next.js and its resolved dependencies, rebuild and restart the application. Check sharp separately; no remote deployment or feature configuration is verified.",
        },
        "langflow" => AdvisorySpec {
            id: "langflow-october-security-update",
            source: "https://www.ibm.com/support/pages/node/7294467",
            affected_range: ">=1.0.0 <=1.12.8",
            fixed_versions: "1.13.0",
            prerequisites: "Langflow OSS server; MCP enumeration, auto-login and other exposed features have distinct prerequisites.",
            remediation: "Upgrade Langflow to 1.13.0 or later through the vendor, rebuild its environment/image and restart the service; review authentication and prior exposure.",
        },
        "lmdeploy" => AdvisorySpec {
            id: "lmdeploy-update-weights-pickle",
            source: "https://www.vulncheck.com/advisories/lmdeploy-0.9.0-through-0.18.0-unauthenticated-rce-via-update-weights-pickle-deserialization",
            affected_range: ">=0.9.0 <=0.18.0",
            fixed_versions: "No fixed release verified as of 2026-11-03",
            prerequisites: "LMDeploy api_server accepts attacker-controlled serialized tensors at /update_weights. Package presence does not establish a reachable server.",
            remediation: "Remove untrusted access to the service and review upstream PR #4964. Do not treat a newer version or an unmerged fix as remediation without vendor verification.",
        },
        "sglang" => AdvisorySpec {
            id: "sglang-kv-cache-update",
            source: "https://blog.cloudflare.com/kv-cache-exposure-remediation/",
            affected_range: "0.5.x <0.5.22 require update review",
            fixed_versions: "0.5.22 recommended baseline",
            prerequisites: "Disaggregated prefill/decode with insufficient KV pool capacity; local package metadata cannot prove GPU configuration or cloud tenant isolation.",
            remediation: "Update SGLang to the recommended baseline, restart both roles and verify KV pool capacity against context length. Cloudflare reports its hosted incident remediated; this finding concerns local installations.",
        },
        "pgadmin4" => AdvisorySpec {
            id: "pgadmin4-october-security-update",
            source: "https://www.pgadmin.org/docs/pgadmin4/9.19/release_notes_9_19.html",
            affected_range: "Earlier releases require update review",
            fixed_versions: "9.19",
            prerequisites: "Import/Export and authentication/credential handling depend on desktop versus server mode and permissions.",
            remediation: "Update pgAdmin and restart it. Review the 9.19 server password-command migration and credentials; updating a PostgreSQL server alone does not update pgAdmin.",
        },
        "atlantis" => AdvisorySpec {
            id: "atlantis-october-security-update",
            source: "https://github.com/runatlantis/atlantis/releases/tag/v0.49.0",
            affected_range: "0.x <0.49.0 require update review",
            fixed_versions: "0.49.0",
            prerequisites: "Webhook, workflow and Terraform plan/apply exposure depends on server settings; metadata does not verify webhook authentication.",
            remediation: "Upgrade Atlantis, configure a webhook secret and review the breaking changes: clone-host validation and removal of bundled Terraform/OpenTofu. Restart the service.",
        },
        "bind" => AdvisorySpec {
            id: "bind-gss-tsig-memory-corruption",
            source: "https://kb.isc.org/docs/cve-2026-94300",
            affected_range: "9.11.0 through 9.18.50; 9.20.0 through 9.20.29; 9.21.0 through 9.21.26",
            fixed_versions: "9.20.30; 9.21.27",
            prerequisites: "named receives replayed GSS-TSIG messages while a negotiated key is valid. Client tools alone do not establish a running vulnerable DNS server.",
            remediation: "Upgrade to an ISC-supported patched branch and restart named. No 9.18 fix is asserted; verify vendor backports and Supported Preview Edition builds separately.",
        },
        "freeswitch" => AdvisorySpec {
            id: "freeswitch-sip-message-api",
            source: "https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p",
            affected_range: "<=1.11.2",
            fixed_versions: "1.11.3",
            prerequisites: "A SIP profile accepts inbound MESSAGE; API chat dispatch can invoke process-level commands. Authentication alone is not a complete mitigation.",
            remediation: "Upgrade to 1.11.3 or later and restart. Review inbound chat and enable-chat-api-proto settings and investigate prior exposure; other modules require their own configuration review.",
        },
        "bitcoin" => AdvisorySpec {
            id: "bitcoin-core-tcp-oom",
            source: "https://bitcoincore.org/en/2026/10/28/disclose-tcp-oom/",
            affected_range: "29.x <29.5; 30.x <30.4; 31.x <31.2; 32.x <32.1 require update review",
            fixed_versions: "29.5; 30.4; 31.2; 32.1",
            prerequisites: "Bitcoin Core node on non-Linux platforms, including macOS, connected to an untrusted peer; this assessment covers CVE-2026-117350 only.",
            remediation: "Update Bitcoin Core within a maintained branch and restart the node. This does not assess wallet signatures, the separate undo-file issue or remote nodes.",
        },
        "jenkins" => AdvisorySpec {
            id: "jenkins-october-core-update",
            source: "https://www.jenkins.io/security/advisory/2026-10-28/",
            affected_range: "Weekly <=2.587; LTS <=2.580.1",
            fixed_versions: "Weekly 2.588; LTS 2.580.2",
            prerequisites: "Jenkins controller; individual issues depend on permissions, agents or the setup wizard. Formula identity selects weekly versus LTS; plugins are separate.",
            remediation: "Upgrade the appropriate Jenkins channel and restart the controller. Review plugins, permissions and setup state; a patched on-disk WAR does not prove the running JVM restarted.",
        },
        "laravel/framework" => AdvisorySpec {
            id: "laravel-token-guard",
            source: "https://github.com/laravel/framework/security/advisories/GHSA-f9x3-7vq9-cph6",
            affected_range: "<12.68.0; >=13.0.0 <13.29.0",
            fixed_versions: "12.68.0; 13.29.0",
            prerequisites: "Standard TokenGuard API authentication with database configurations such as MySQL/MariaDB that mishandle non-string credentials.",
            remediation: "Update the installed laravel/framework dependency on the appropriate branch and redeploy/restart workers. Review guard/database configuration; local vendor metadata does not verify production.",
        },
        "drupal/core" => AdvisorySpec {
            id: "drupal-field-ui-rce",
            source: "https://www.drupal.org/sa-core-2026-014",
            affected_range: ">=8.9.0 <10.6.19; >=11.0.0 <11.3.19; >=11.4.0 <11.4.10; 12 prereleases require review",
            fixed_versions: "10.6.19; 11.3.19; 11.4.10 (stable branches)",
            prerequisites: "Field UI enabled with contributed modules or custom code exposing an exploit path; core alone is not directly exploitable.",
            remediation: "Update to a patched supported branch or uninstall field_ui as the vendor mitigation. Rebuild/redeploy and verify module state; old unsupported branches and Drupal 12 prereleases need separate review.",
        },
        _ => return None,
    })
}

pub fn numeric(value: &str, parts: usize) -> Option<Vec<u32>> {
    let segs: Vec<&str> = value.split('.').collect();
    if segs.len() != parts {
        return None;
    }
    let mut out = Vec::with_capacity(parts);
    for seg in segs {
        if seg.is_empty() || seg.len() > 5 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push(seg.parse::<u32>().ok()?);
    }
    Some(out)
}

fn num2(value: &str) -> Option<(u32, u32)> {
    let v = numeric(value, 2)?;
    Some((v[0], v[1]))
}

fn num3(value: &str) -> Option<(u32, u32, u32)> {
    let v = numeric(value, 3)?;
    Some((v[0], v[1], v[2]))
}

fn num4(value: &str) -> Option<(u32, u32, u32, u32)> {
    let v = numeric(value, 4)?;
    Some((v[0], v[1], v[2], v[3]))
}

static MAGENTO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^2\.4\.([4-9])-2026-(sep|oct)$").unwrap());
static LM_STUDIO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})(?:\+([0-9]{1,5}))?$").unwrap()
});
static CLICKHOUSE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9.]+)-(lts|stable)$").unwrap());

pub fn advisory_row(product: &str, state: &str, reviewed_at: &str) -> Value {
    let spec = advisory_spec(product).expect("known advisory product");
    json!({
        "id": spec.id,
        "state": state,
        "source": spec.source,
        "reviewed_at": reviewed_at,
        "verification": "primary_reviewed",
        "affected_range": spec.affected_range,
        "fixed_versions": spec.fixed_versions,
        "platform": "Installed upstream software; platform/configuration prerequisites apply",
        "prerequisites": spec.prerequisites,
        "remediation": spec.remediation,
        "enforcement": "finding_only",
        "backports": "Vendor backports, prereleases, development builds and unreviewed branches require independent verification.",
    })
}

pub fn findings(name: &str, version: &str) -> Vec<Value> {
    if !is_known_name(name) {
        return Vec::new();
    }
    if november_advisories::is_known_name(name) {
        let (product, state) = november_advisories::states(name, version);
        return vec![advisory_row(
            product,
            state,
            november_advisories::REVIEWED_AT,
        )];
    }
    if remaining_advisories::is_known_name(name) {
        let (product, state) = remaining_advisories::states(name, version);
        if matches!(product, "cursor-browser" | "embedded-browser") {
            let mut row = advisory_row(product, state, remaining_advisories::EMBRACE_REVIEWED_AT);
            if product == "cursor-browser" {
                row["reported_fix_date"] = json!(remaining_advisories::CURSOR_FIX_REPORTED);
            } else {
                // This review is about app presence alone. A version update
                // gives us no new evidence until the advisory is revised.
                row["review_scope"] = json!("installation");
            }
            return vec![row];
        }
        return vec![advisory_row(product, state, REVIEWED_AT)];
    }
    let product = match name {
        "jenkins-lts" => "jenkins",
        "magento/product-community-edition" | "magento/product-enterprise-edition" => "magento",
        "org.keycloak:keycloak-services" => "keycloak",
        "com.fasterxml.jackson.core:jackson-databind" | "tools.jackson.core:jackson-databind" => {
            "jackson"
        }
        other => other,
    };

    let mut state = "unresolved";
    let v = num3(version);

    match name {
        "next" => {
            if let Some(ver) = v {
                let fix = match (ver.0, ver.1) {
                    (15, 5) => Some((15, 5, 28)),
                    (16, 4) => Some((16, 4, 1)),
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
        }
        "langflow" => {
            if let Some(ver) = v {
                if ((1, 0, 0)..=(1, 12, 8)).contains(&ver) {
                    state = "affected_version";
                } else if ((1, 13, 0)..(2, 0, 0)).contains(&ver) {
                    state = "fixed_for_advisory";
                }
            }
        }
        "lmdeploy" => {
            if let Some(ver) = v {
                if ((0, 9, 0)..=(0, 18, 0)).contains(&ver) {
                    state = "affected_version";
                }
            }
        }
        "sglang" => {
            if let Some(ver) = v {
                if (ver.0, ver.1) == (0, 5) {
                    state = if ver < (0, 5, 22) {
                        "update_available"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "pgadmin4" => {
            if let Some(v2) = num2(version) {
                if (1..=9).contains(&v2.0) {
                    state = if v2 < (9, 19) {
                        "update_available"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "atlantis" => {
            if let Some(ver) = v {
                if ver.0 == 0 {
                    state = if ver < (0, 49, 0) {
                        "update_available"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "bind" => {
            if let Some(ver) = v {
                if ((9, 11, 0)..=(9, 18, 50)).contains(&ver) {
                    state = "affected_version";
                } else {
                    let fix = match (ver.0, ver.1) {
                        (9, 20) => Some((9, 20, 30)),
                        (9, 21) => Some((9, 21, 27)),
                        _ => None,
                    };
                    if let Some(f) = fix {
                        state = if ver < f {
                            "affected_version"
                        } else {
                            "fixed_for_advisory"
                        };
                    }
                }
            }
        }
        "freeswitch" => {
            if let Some(ver) = v {
                if ver.0 == 1 {
                    state = if ver < (1, 11, 3) {
                        "affected_version"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "bitcoin" => {
            if let Some(v2) = num2(version) {
                let fix = match v2.0 {
                    29 => Some((29, 5)),
                    30 => Some((30, 4)),
                    31 => Some((31, 2)),
                    32 => Some((32, 1)),
                    _ => None,
                };
                if let Some(f) = fix {
                    state = if v2 < f {
                        "update_available"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "jenkins" => {
            if let Some(v2) = num2(version) {
                if v2.0 == 2 {
                    state = if v2 < (2, 588) {
                        "affected_version"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "jenkins-lts" => {
            if let Some(ver) = v {
                if ver.0 == 2 {
                    if ver < (2, 580, 2) {
                        state = "affected_version";
                    } else if (ver.0, ver.1) == (2, 580) {
                        state = "fixed_for_advisory";
                    }
                }
            }
        }
        "laravel/framework" => {
            if let Some(ver) = v {
                if ver < (12, 68, 0) || ((13, 0, 0)..(13, 29, 0)).contains(&ver) {
                    state = "affected_version";
                } else if matches!(ver.0, 12 | 13) {
                    state = "fixed_for_advisory";
                }
            }
        }
        "drupal/core" => {
            if let Some(ver) = v {
                if ((8, 9, 0)..(10, 6, 19)).contains(&ver)
                    || ((11, 0, 0)..(11, 3, 19)).contains(&ver)
                    || ((11, 4, 0)..(11, 4, 10)).contains(&ver)
                {
                    state = "affected_version";
                } else if matches!((ver.0, ver.1), (10, 6) | (11, 3 | 4)) {
                    state = "fixed_for_advisory";
                }
            }
        }
        "drupal/commerce" => {
            let ver_opt = v.or_else(|| num2(version).map(|(a, b)| (a, b, 0)));
            if let Some(ver) = ver_opt {
                if ver < (2, 41, 0) || ((3, 0, 0)..(3, 3, 13)).contains(&ver) {
                    state = "affected_version";
                } else if matches!(ver.0, 2 | 3) {
                    state = "fixed_for_advisory";
                }
            }
        }
        _ if product == "magento" => {
            if let Some(caps) = MAGENTO_RE.captures(version) {
                if let Ok(minor) = caps[1].parse::<u32>() {
                    let supported = if name.ends_with("enterprise-edition") {
                        (4..=9).contains(&minor)
                    } else {
                        (7..=9).contains(&minor)
                    };
                    if supported {
                        state = if &caps[2] == "oct" {
                            "fixed_for_advisory"
                        } else {
                            "affected_version"
                        };
                    }
                }
            }
        }
        "epics-base" => {
            if let Some(ver) = v {
                if (ver.0, ver.1) == (7, 0) {
                    state = if ver < (7, 0, 11) {
                        "affected_version"
                    } else {
                        "fixed_for_advisory"
                    };
                }
                if ver < (7, 0, 0) {
                    state = "affected_version";
                }
            }
        }
        "lm-studio" => {
            if let Some(caps) = LM_STUDIO_RE.captures(version) {
                if let Some(base) = num3(&caps[1]) {
                    if base < (0, 4, 22) {
                        state = "affected_version";
                    } else if (base.0, base.1) == (0, 4) && base > (0, 4, 22) {
                        state = "fixed_for_advisory";
                    } else if base == (0, 4, 22) {
                        if let Some(build_m) = caps.get(2) {
                            let build: u32 = build_m.as_str().parse().unwrap_or(0);
                            state = if build >= 1 {
                                "fixed_for_advisory"
                            } else {
                                "affected_version"
                            };
                        }
                    }
                }
            }
        }
        "clickhouse" => {
            if let Some(caps) = CLICKHOUSE_RE.captures(version) {
                if let Some(v4) = num4(&caps[1]) {
                    let expected_chan = match (v4.0, v4.1) {
                        (26, 3) => Some(("lts", (26, 3, 62, 3))),
                        (26, 8) => Some(("lts", (26, 8, 36, 3))),
                        (26, 9) => Some(("stable", (26, 9, 27, 3))),
                        (26, 10) => Some(("stable", (26, 10, 3, 7))),
                        _ => None,
                    };
                    if let Some((chan, fix)) = expected_chan {
                        if &caps[2] == chan {
                            state = if v4 < fix {
                                "update_available"
                            } else {
                                "fixed_for_advisory"
                            };
                        }
                    }
                }
            }
        }
        _ if product == "keycloak" => {
            if let Some(ver) = v {
                if ((26, 0, 0)..(26, 4, 15)).contains(&ver)
                    || ((26, 5, 0)..(26, 6, 6)).contains(&ver)
                    || ((26, 7, 0)..(26, 7, 2)).contains(&ver)
                {
                    state = "affected_version";
                } else if matches!((ver.0, ver.1), (26, 4 | 6 | 7)) {
                    state = "fixed_for_advisory";
                }
            }
        }
        _ if product == "jackson" => {
            if let Some(ver) = v {
                if name.starts_with("com.fasterxml.") {
                    if ((2, 10, 0)..=(2, 18, 11)).contains(&ver)
                        || ((2, 19, 0)..=(2, 21, 7)).contains(&ver)
                        || ((2, 22, 0)..=(2, 22, 3)).contains(&ver)
                    {
                        state = "affected_version";
                    } else if matches!((ver.0, ver.1), (2, 18 | 21 | 22)) {
                        state = "fixed_for_advisory";
                    }
                } else if ((3, 0, 0)..=(3, 1, 7)).contains(&ver)
                    || ((3, 2, 0)..=(3, 2, 3)).contains(&ver)
                {
                    state = "affected_version";
                } else if matches!((ver.0, ver.1), (3, 1 | 2)) {
                    state = "fixed_for_advisory";
                }
            }
        }
        "wordpress" => {
            let ver_opt = v.or_else(|| num2(version).map(|(a, b)| (a, b, 0)));
            let july = match ver_opt {
                Some(ver) => match (ver.0, ver.1) {
                    (6, 8) => {
                        if ver < (6, 8, 6) {
                            "update_available"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    (6, 9) => {
                        if ver < (6, 9, 5) {
                            "update_available"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    (7, 0) => {
                        if ver < (7, 0, 2) {
                            "update_available"
                        } else {
                            "fixed_for_advisory"
                        }
                    }
                    (7, 1) => "fixed_for_advisory",
                    _ => "unresolved",
                },
                None => "unresolved",
            };
            let october = match ver_opt {
                Some(ver) if (ver.0, ver.1) == (7, 1) => {
                    if ver < (7, 1, 4) {
                        "update_available"
                    } else {
                        "fixed_for_advisory"
                    }
                }
                _ => "unresolved",
            };
            return vec![
                advisory_row("wordpress-july", july, REVIEWED_AT),
                advisory_row("wordpress-october", october, REVIEWED_AT),
            ];
        }
        "avada" => {
            if let Some(ver) = v {
                if ver.0 == 7 {
                    state = if ver < (7, 16, 4) {
                        "update_available"
                    } else {
                        "fixed_for_advisory"
                    };
                }
            }
        }
        "richdocumentscode" => {
            if let Some(ver) = v {
                if ver < (26, 4, 303) {
                    state = "affected_version";
                } else if (ver.0, ver.1) == (26, 4) {
                    state = "fixed_for_advisory";
                }
            }
        }
        "gitlab" => {
            if let Some(ver) = v {
                let fix = match (ver.0, ver.1) {
                    (18, 11) => Some((18, 11, 13)),
                    (19, 0) => Some((19, 0, 10)),
                    (19, 1) => Some((19, 1, 9)),
                    (19, 2) => Some((19, 2, 9)),
                    (19, 3) => Some((19, 3, 6)),
                    (19, 4) => Some((19, 4, 3)),
                    (19, 5) => Some((19, 5, 1)),
                    _ => None,
                };
                if let Some(f) = fix {
                    state = if ver < f {
                        "affected_version"
                    } else {
                        "fixed_for_advisory"
                    };
                }
                if ((7, 0, 0)..(18, 11, 0)).contains(&ver) {
                    state = "affected_version";
                }
            }
        }
        _ => {}
    }

    vec![advisory_row(product, state, REVIEWED_AT)]
}
