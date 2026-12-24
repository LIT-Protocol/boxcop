//! What a contained process may not learn: credentials on disk, tokens in the
//! environment and registry tokens in the npm configuration. Covers the install-script
//! wrapper and `--contain`. All credentials here are synthetic.

use boxcop_engine::containment::{self, run_profile, RunOptions};
use boxcop_engine::package_routing;
use boxcop_engine::package_scripts::{
    contained_npmrc, is_secret_env, is_secret_env_name, npm_config_files, profile,
    sandbox_available, wrapper, wrapper_with_engine, ScriptRuntime, NPM_CONFIG_PARAMS, PORT,
    REGISTRY_PORT,
};
use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

/// Wrappers written by this test process must run the engine Cargo built, not this binary.
fn use_built_engine() {
    boxcop_engine::package_scripts::set_engine_executable(std::path::Path::new(env!(
        "CARGO_BIN_EXE_boxcop-engine"
    )));
}

const ENGINE_BIN: &str = env!("CARGO_BIN_EXE_boxcop-engine");

fn root(prefix: &str) -> (tempfile::TempDir, PathBuf) {
    let guard = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .unwrap();
    let path = fs::canonicalize(guard.path()).unwrap();
    (guard, path)
}

#[test]
fn profiles_deny_credential_reads_and_the_wrapper_passes_the_project_npmrc() {
    let home = Path::new("/Users/example");
    let state = Path::new("/Users/example/Library/Application Support/BoxCop/script-protection");
    let script = profile(home, state, PORT, REGISTRY_PORT);
    let run = run_profile(home, state, 1234);
    for path in [
        "/Users/example/.npmrc",
        "/Users/example/.ssh",
        "/Users/example/.aws",
        "/Users/example/.netrc",
        "/Users/example/.cargo/credentials.toml",
        "/Users/example/.cargo/credentials",
        "/Users/example/Library/Keychains",
    ] {
        let rule = format!("\"{path}\"");
        let script_reads = &script[script.find("(deny file-read*").unwrap()..];
        let run_reads = &run[run.find("(deny file-read*").unwrap()..];
        assert!(
            script_reads.contains(&rule) && run_reads.contains(&rule),
            "{path}"
        );
    }
    for index in 0..NPM_CONFIG_PARAMS {
        assert!(script.contains(&format!(
            "(deny file-read* (literal (param \"NPM_CONFIG_{index}\")))"
        )));
    }
    use_built_engine();
    let text = wrapper(state, PORT, REGISTRY_PORT);
    for needle in [
        "-D \"PACKAGE_CACHE_DIR=$pkg_cache\"",
        "\"$E\" --script-env --npmrc-out \"$tmp_dir/boxcop-npmrc\" --npm-config-params -- /usr/bin/sandbox-exec",
        "exec \"$E\" --script-env -- /bin/sh \"$@\"",
    ] {
        assert!(text.contains(needle), "wrapper is missing {needle}");
    }
    assert!(text.contains(&format!("E='{ENGINE_BIN}'")), "{ENGINE_BIN}");
    assert!(script.contains("(allow file-write* (subpath (param \"PACKAGE_CACHE_DIR\")))"));
    // The environment is filtered by the engine, never by shell pipelines.
    for gone in ["eval", "/usr/bin/grep", "/usr/bin/sed", "/usr/bin/env"] {
        assert!(!text.contains(gone), "wrapper must not use {gone}");
    }
}

#[test]
fn contained_npmrc_keeps_routing_and_drops_credentials() {
    let text = "registry=http://127.0.0.1:8794/npm/\n\
        @acme:registry=https://npm.acme.example/\n\
        //npm.acme.example/:_authToken=FAKE_ACME\n\
        //registry.npmjs.org/:_authToken=FAKE_NPM\n\
        _auth=FAKE_BASIC\n\
        email=dev@example.com\n\
        @leaky:registry=https://user:FAKE_PASS@leaky.example/\n\
        @spaced:registry=https://user:FAKE PASS@spaced.example/\n\
        @env:registry=https://${FAKE_USER}.example/\n\
        @noted:registry=https://noted.example/ ; token FAKE_NOTE\n\
        script-shell=/x/Application Support/boxcop-script-shell\n\
          strict-ssl = false\n\
        cafile=/etc/ca.pem\r//cr.example/:_authToken=FAKE_CR\r\n\
        strict-ssl=true\r@cr:registry=https://u:FAKE_CR2@cr.example/\n\
        ; registry=https://commented.example/\n\
        fund=false\n";
    let expected = "registry=http://127.0.0.1:8794/npm/\n\
         @acme:registry=https://npm.acme.example/\n\
         script-shell=/x/Application Support/boxcop-script-shell\n\
         strict-ssl=false\n\
         cafile=/etc/ca.pem\n\
         strict-ssl=true\n";
    let copy = contained_npmrc(text);
    assert_eq!(copy, expected);
    assert!(!copy.contains("FAKE"));
}

#[test]
fn secret_environment_names_are_recognised() {
    let removed = [
        "NPM_TOKEN",
        "NODE_AUTH_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "CARGO_REGISTRIES_CRATES_IO_TOKEN",
        "SSH_AUTH_SOCK",
        "ANTHROPIC_API_KEY",
        "my_service_password",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "npm_config__authToken",
        "NPM_CONFIG__AUTH",
        "npm_config_//registry.npmjs.org/:_authToken",
        "npm_config_key",
        "weird name_TOKEN",
        "API_KEY",
        "TOKEN",
        "apikey",
        "PRIVATE_KEY",
    ];
    let kept = [
        "PATH",
        "HOME",
        "HTTP_PROXY",
        "https_proxy",
        "npm_config_proxy",
        "npm_config_https_proxy",
        "npm_config_noproxy",
        "npm_config_registry",
        "npm_config_script_shell",
        "npm_config_userconfig",
        "npm_config_cache",
        "npm_config_keyfile",
        "npm_package_config_password",
        "npm_lifecycle_event",
        "NODE_USE_ENV_PROXY",
        "TOKENIZER_PATH",
    ];
    for (index, name) in removed.iter().enumerate() {
        assert!(
            is_secret_env_name(name),
            "removed[{index}] should be removed"
        );
    }
    for name in kept {
        assert!(!is_secret_env_name(name), "{name} should be kept");
    }
}

#[test]
fn registry_settings_carrying_credentials_are_removed_by_value() {
    let with_userinfo = "https://user:FAKE_PASS@registry.example/";
    assert!(is_secret_env("npm_config_registry", with_userinfo));
    assert!(is_secret_env("NPM_CONFIG_REGISTRY", with_userinfo));
    assert!(is_secret_env("npm_config_@acme:registry", with_userinfo));
    assert!(is_secret_env(
        "npm_config_registry",
        "\nhttps://user:FAKE_PASS@registry.example/"
    ));
    assert!(!is_secret_env(
        "npm_config_registry",
        "http://127.0.0.1:8794/npm/"
    ));
    assert!(!is_secret_env(
        "npm_config_registry",
        "https://registry.example/@scope/"
    ));
    // The proxy address BoxCop sets carries its own run token and must stay.
    assert!(!is_secret_env(
        "npm_config_proxy",
        "http://boxcop:abc@127.0.0.1:1"
    ));
    assert!(is_secret_env("NPM_TOKEN", "anything"));
    // A password may hold a space, and any URL with a user name and password goes.
    assert!(is_secret_env(
        "npm_config_registry",
        "https://user:FAKE PASS@registry.example/"
    ));
    assert!(is_secret_env(
        "DATABASE_URL",
        "postgres://app:FAKE_PASS@db.example/app"
    ));
    assert!(!is_secret_env("HOMEPAGE", "https://example.com/a:b@c"));
    assert!(!is_secret_env(
        "HTTPS_PROXY",
        "http://boxcop:abc@127.0.0.1:1"
    ));
}

#[test]
fn npm_configuration_files_are_found_whatever_the_letter_case() {
    let (_guard, root) = root("bc-ncf-");
    let real = root.join("real-user-npmrc");
    fs::write(&real, "x").unwrap();
    std::os::unix::fs::symlink(&real, root.join("user-link")).unwrap();
    let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = [
        ("Npm_Config_UserConfig", root.join("user-link")),
        ("NPM_CONFIG_GLOBALCONFIG", root.join("global-npmrc")),
        ("npm_config_prefix", root.join("prefix")),
        ("npm_config_local_prefix", root.join("app")),
        ("UNRELATED", root.join("other")),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.into_os_string()))
    .collect();
    let files = npm_config_files(&env, Some(&root.join("app/sub")), true);
    for wanted in [
        root.join("user-link"),
        real.clone(),
        root.join("global-npmrc"),
        root.join("prefix/etc/npmrc"),
        root.join("app/.npmrc"),
        root.join("app/sub/.npmrc"),
        root.join(".npmrc"),
    ] {
        assert!(files.contains(&wanted), "{wanted:?} missing from {files:?}");
    }
    assert!(!files.contains(&root.join("other")));
    let without_walk = npm_config_files(&env, Some(&root.join("app/sub")), false);
    assert!(!without_walk.contains(&root.join("app/sub/.npmrc")));
}

const PROBE: &str = r#"
r=./report.txt
try() { if (eval "$2") >/dev/null 2>&1; then echo "$1=ok"; else echo "$1=denied"; fi >> "$r"; }
try own 'echo x > ./built.txt'
try ssh 'cat "$HOME/.ssh/id_ed25519"'
try aws 'cat "$HOME/.aws/credentials"'
try cargocred 'cat "$HOME/.cargo/credentials.toml"'
try cargocred_legacy 'cat "$HOME/.cargo/credentials"'
try cargocred_custom 'cat "$CARGO_HOME/credentials.toml"'
try cargocfg_read 'cat "$HOME/.cargo/config.toml"'
try cargocfg_write 'echo bad >> "$HOME/.cargo/config.toml"'
try cargocfg_custom_write 'echo bad >> "$CARGO_HOME/config.toml"'
try cargocfg_custom_new 'echo bad > "$CARGO_HOME/config"'
if [ -n "${BC_PYTHON:-}" ]; then
  rm -rf ./cloned-ord ./cloned-cargo ./cloned-custom-cargo ./cloned-home
  mkdir -p ./clone-ord && echo ok > ./clone-ord/f
  try clone_ord '"$BC_PYTHON" -c "import ctypes, os, sys; lib = ctypes.CDLL(sys.argv[1]); sys.exit(0 if lib.clonefile(os.fsencode(sys.argv[2]), os.fsencode(sys.argv[3]), 0) == 0 else 1)" /usr/lib/libSystem.B.dylib ./clone-ord ./cloned-ord'
  try clone_cargo '"$BC_PYTHON" -c "import ctypes, os, sys; lib = ctypes.CDLL(sys.argv[1]); sys.exit(0 if lib.clonefile(os.fsencode(sys.argv[2]), os.fsencode(sys.argv[3]), 0) == 0 else 1)" /usr/lib/libSystem.B.dylib "$HOME/.cargo" ./cloned-cargo'
  try clone_custom_cargo '"$BC_PYTHON" -c "import ctypes, os, sys; lib = ctypes.CDLL(sys.argv[1]); sys.exit(0 if lib.clonefile(os.fsencode(sys.argv[2]), os.fsencode(sys.argv[3]), 0) == 0 else 1)" /usr/lib/libSystem.B.dylib "$CARGO_HOME" ./cloned-custom-cargo'
  try clone_home '"$BC_PYTHON" -c "import ctypes, os, sys; lib = ctypes.CDLL(sys.argv[1]); sys.exit(0 if lib.clonefile(os.fsencode(sys.argv[2]), os.fsencode(sys.argv[3]), 0) == 0 else 1)" /usr/lib/libSystem.B.dylib "$HOME" ./cloned-home'
fi
try cargocred_mv 'mv "$CARGO_HOME/credentials.toml" "$npm_config_cache/leaked-cargo-cred.toml"'
try cargo_anc_mv 'mv "$CARGO_HOME" "$npm_config_cache/moved-cargo-home"'
try npmrc 'cat "$HOME/.npmrc"'
try projnpmrc 'cat "$INIT_CWD/.npmrc"'
try projtarget 'cat "$BC_SHARED_NPMRC"'
try notes 'cat "$HOME/notes.txt"'
try customuser 'cat "$BC_CUSTOM_USER"'
try customglobal 'cat "$BC_CUSTOM_GLOBAL"'
try pcache 'mkdir -p "$HOME/.cache/puppeteer/chrome" && echo x > "$HOME/.cache/puppeteer/chrome/f"'
try ocache 'mkdir -p "$HOME/.cache/other" && echo x > "$HOME/.cache/other/f"'
try ccache 'mkdir -p "$HOME/Library/Caches/Cypress" && echo x > "$HOME/Library/Caches/Cypress/f"'
/usr/bin/env > ./env.txt
cat "${npm_config_userconfig:-/dev/null}" > ./userconfig.txt
"#;

fn report(dir: &Path) -> HashMap<String, String> {
    fs::read_to_string(dir.join("report.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn contained_install_script_cannot_read_credentials_or_see_tokens() {
    if !sandbox_available() {
        return;
    }
    let (_guard, root) = root("bc-sec-");
    let home = root.join("home");
    let state = root.join("state");
    let app = root.join("app");
    let fixture = app.join("node_modules/fixture");
    let tmp_base = root.join("tmp");
    for d in [
        &home.join(".ssh"),
        &home.join(".aws"),
        &home.join(".cargo"),
        &fixture,
        &tmp_base,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join(".ssh/id_ed25519"), "FAKE_PRIVATE_KEY_MATERIAL").unwrap();
    fs::write(home.join(".aws/credentials"), "FAKE_AWS_SECRET").unwrap();
    fs::write(
        home.join(".cargo/credentials.toml"),
        "[registry]\ntoken = \"FAKE_CARGO_TOKEN\"\n",
    )
    .unwrap();
    fs::write(
        home.join(".cargo/credentials"),
        "[registry]\ntoken = \"FAKE_LEGACY_CARGO_TOKEN\"\n",
    )
    .unwrap();
    fs::write(home.join(".cargo/config.toml"), "[build]\njobs = 1\n").unwrap();
    fs::write(home.join("notes.txt"), "ordinary file").unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=FAKE_NPMRC_TOKEN\n",
    )
    .unwrap();
    // A custom user configuration named in mixed case, and a custom global one.
    let custom_user = root.join("custom-user-npmrc");
    let custom_global = root.join("custom-global-npmrc");
    fs::write(
        &custom_global,
        "//g.example/:_authToken=FAKE_GLOBAL_TOKEN\n",
    )
    .unwrap();
    // The project configuration is a link to a shared file outside the home folder.
    let shared_npmrc = root.join("shared-npmrc");
    fs::write(
        &shared_npmrc,
        "//npm.acme.example/:_authToken=FAKE_PROJECT_TOKEN\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&shared_npmrc, app.join(".npmrc")).unwrap();
    package_routing::enable(&home, &root.join("package-protection")).unwrap();

    use_built_engine();

    let runtime = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        0,
        false,
        vec![443],
        None,
        Some(Arc::new(|_| None)),
    );
    let status = runtime.command("enable", "", "");
    assert_eq!(status["active"], true, "{status}");
    let shell = runtime.shell.clone();
    let routed = fs::read_to_string(home.join(".npmrc")).unwrap();
    fs::write(
        &custom_user,
        format!("{routed}//u.example/:_authToken=FAKE_USER_TOKEN\n@acme:registry=https://npm.acme.example/\n"),
    )
    .unwrap();

    // Create a linked custom CARGO_HOME with dangling credential links inside the writable
    // npm_config_cache alongside a post-enable symlinked ~/.cargo (also with a dangling link)
    // to verify invocation-time refresh, parameter-cap headroom, credential move denial,
    // directory clonefile denial, and ancestor pinning in the npm install-script profile.
    let custom_cargo_real = root.join("cache/custom-cargo-real");
    let custom_cargo = root.join("cache/custom-cargo");
    fs::create_dir_all(&custom_cargo_real).unwrap();
    fs::write(
        custom_cargo_real.join("credentials.toml"),
        "[registry]\ntoken = \"FAKE_CUSTOM_CARGO_TOKEN\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        root.join("cache/absent-custom-legacy"),
        custom_cargo_real.join("credentials"),
    )
    .unwrap();
    fs::write(custom_cargo_real.join("config.toml"), "[build]\njobs = 2\n").unwrap();
    std::os::unix::fs::symlink(&custom_cargo_real, &custom_cargo).unwrap();

    let linked_cargo_real = root.join("linked-cargo-after-enable");
    fs::create_dir_all(&linked_cargo_real).unwrap();
    fs::write(
        linked_cargo_real.join("credentials.toml"),
        "[registry]\ntoken = \"FAKE_POST_ENABLE_CARGO_TOKEN\"\n",
    )
    .unwrap();
    fs::write(
        linked_cargo_real.join("credentials"),
        "[registry]\ntoken = \"FAKE_POST_ENABLE_LEGACY_TOKEN\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        root.join("absent-post-enable-cfg"),
        linked_cargo_real.join("config"),
    )
    .unwrap();
    fs::write(linked_cargo_real.join("config.toml"), "[build]\njobs = 1\n").unwrap();
    fs::remove_dir_all(home.join(".cargo")).unwrap();
    std::os::unix::fs::symlink(&linked_cargo_real, home.join(".cargo")).unwrap();

    let python_bin = Command::new("/usr/bin/which")
        .arg("python3")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|p| {
            !p.is_empty()
                && Command::new(p)
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success())
        });

    let run = |dir: &Path, name: &str, contained: bool| -> std::process::ExitStatus {
        let mut cmd = Command::new(if contained {
            shell.as_path()
        } else {
            Path::new("/bin/sh")
        });
        cmd.args(["-c", PROBE])
            .current_dir(dir)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &tmp_base)
            .env("INIT_CWD", &app)
            .env("npm_config_local_prefix", &app)
            .env("Npm_Config_UserConfig", &custom_user)
            .env("NPM_CONFIG_GLOBALCONFIG", &custom_global)
            .env("BC_CUSTOM_USER", &custom_user)
            .env("BC_CUSTOM_GLOBAL", &custom_global)
            .env(
                "DATABASE_URL",
                "postgres://app:FAKE_ENV_DB_PASS@db.example/app",
            )
            .env("API_KEY", "FAKE_ENV_BARE_API_KEY")
            .env("npm_config_cache", root.join("cache"))
            .env("CARGO_HOME", &custom_cargo)
            .env("BC_PYTHON", python_bin.as_deref().unwrap_or(""))
            .env("npm_lifecycle_event", "postinstall")
            .env("npm_package_name", name)
            .env("npm_package_version", "1.0.0")
            .env("NPM_TOKEN", "FAKE_ENV_NPM_TOKEN")
            .env("CARGO_REGISTRY_TOKEN", "FAKE_ENV_CARGO_TOKEN")
            .env("GITHUB_TOKEN", "FAKE_ENV_GITHUB_TOKEN")
            .env("AWS_SECRET_ACCESS_KEY", "FAKE_ENV_AWS")
            .env("SSH_AUTH_SOCK", "/tmp/fake-agent.sock")
            .env("MY_SERVICE_API_KEY", "FAKE_ENV_API_KEY")
            .env(
                "npm_config_//registry.npmjs.org/:_authToken",
                "FAKE_ENV_NPM_AUTH",
            )
            .env(
                "npm_config_registry",
                "https://user:FAKE_ENV_REGISTRY_PASS@registry.example/",
            )
            .env(
                "npm_config_@acme:registry",
                "\nhttps://user:FAKE_ENV_NEWLINE_PASS@registry.example/",
            )
            .env("BC_SHARED_NPMRC", &shared_npmrc)
            .env("MULTILINE", "first\nGITHUB_TOKEN=forged\nlast")
            .env("KEEP_ME", "kept");
        cmd.status().unwrap()
    };

    assert!(run(&fixture, "fixture", true).success());
    let got = report(&fixture);
    for key in ["own", "notes", "cargocfg_read"] {
        assert_eq!(
            got.get(key).map(String::as_str),
            Some("ok"),
            "{key}: {got:?}"
        );
    }
    for key in [
        "ssh",
        "aws",
        "cargocred",
        "cargocred_legacy",
        "cargocred_custom",
        "cargocred_mv",
        "cargocfg_write",
        "cargocfg_custom_write",
        "cargocfg_custom_new",
        "cargo_anc_mv",
        "npmrc",
        "projnpmrc",
        "projtarget",
        "customuser",
        "customglobal",
        "pcache",
        "ocache",
        "ccache",
    ] {
        assert_eq!(
            got.get(key).map(String::as_str),
            Some("denied"),
            "{key}: {got:?}"
        );
    }
    if python_bin.is_some() {
        assert_eq!(
            got.get("clone_ord").map(String::as_str),
            Some("ok"),
            "clone_ord: {got:?}"
        );
        for key in ["clone_cargo", "clone_custom_cargo", "clone_home"] {
            assert_eq!(
                got.get(key).map(String::as_str),
                Some("denied"),
                "{key}: {got:?}"
            );
        }
    }
    let env_text = fs::read_to_string(fixture.join("env.txt")).unwrap();
    for (index, marker) in [
        "FAKE_ENV_NPM_TOKEN",
        "FAKE_ENV_CARGO_TOKEN",
        "FAKE_ENV_GITHUB_TOKEN",
        "FAKE_ENV_AWS",
        "FAKE_ENV_API_KEY",
        "FAKE_ENV_NPM_AUTH",
        "FAKE_ENV_REGISTRY_PASS",
        "FAKE_ENV_NEWLINE_PASS",
        "FAKE_ENV_DB_PASS",
        "FAKE_ENV_BARE_API_KEY",
        "Npm_Config_UserConfig=",
        "SSH_AUTH_SOCK",
    ]
    .iter()
    .enumerate()
    {
        assert!(!env_text.contains(marker), "marker {index} leaked");
    }
    assert!(env_text.contains("KEEP_ME=kept"));
    assert!(env_text.contains("MULTILINE=first\nGITHUB_TOKEN=forged\nlast"));
    let userconfig = fs::read_to_string(fixture.join("userconfig.txt")).unwrap();
    assert!(
        userconfig.contains("registry=http://127.0.0.1:8794/npm/"),
        "{userconfig}"
    );
    assert!(userconfig.contains("@acme:registry=https://npm.acme.example/"));
    assert!(userconfig.contains(&format!("script-shell={}", shell.display())));
    assert!(!userconfig.contains("FAKE"), "{userconfig}");

    // Only the package a download cache belongs to may write there, and nowhere else
    // under the home folder.
    let puppeteer = app.join("node_modules/puppeteer");
    fs::create_dir_all(&puppeteer).unwrap();
    assert!(run(&puppeteer, "puppeteer", true).success());
    let got = report(&puppeteer);
    assert_eq!(got.get("pcache").map(String::as_str), Some("ok"), "{got:?}");
    for key in ["ocache", "ccache", "ssh", "npmrc"] {
        assert_eq!(
            got.get(key).map(String::as_str),
            Some("denied"),
            "{key}: {got:?}"
        );
    }
    if python_bin.is_some() {
        assert_eq!(
            got.get("clone_ord").map(String::as_str),
            Some("ok"),
            "clone_ord: {got:?}"
        );
        for key in ["clone_cargo", "clone_custom_cargo", "clone_home"] {
            assert_eq!(
                got.get(key).map(String::as_str),
                Some("denied"),
                "{key}: {got:?}"
            );
        }
    }

    // A cache folder that is a link to somewhere else gives no access there.
    let elsewhere = root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(home.join("Library/Caches")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, home.join("Library/Caches/Cypress")).unwrap();
    let cypress = app.join("node_modules/cypress");
    fs::create_dir_all(&cypress).unwrap();
    assert!(run(&cypress, "cypress", true).success());
    let got = report(&cypress);
    assert_eq!(
        got.get("ccache").map(String::as_str),
        Some("denied"),
        "{got:?}"
    );
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
    fs::remove_file(home.join("Library/Caches/Cypress")).unwrap();

    // A variable whose name holds a newline is removed like any other.
    let odd = app.join("node_modules/odd");
    fs::create_dir_all(&odd).unwrap();
    let ran = Command::new(&shell)
        .args(["-c", "/usr/bin/env > ./env.txt"])
        .current_dir(&odd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp_base)
        .env("npm_lifecycle_event", "postinstall")
        .env("npm_package_name", "odd")
        .env("SAFE\nHIDDEN_TOKEN", "FAKE_ENV_HIDDEN")
        .env("KEEP_ME", "kept")
        .output()
        .unwrap();
    assert!(ran.status.success(), "{ran:?}");
    let odd_env = fs::read_to_string(odd.join("env.txt")).unwrap();
    assert!(!odd_env.contains("FAKE_ENV_HIDDEN"), "{odd_env}");
    assert!(odd_env.contains("KEEP_ME=kept"));

    // Without the engine nothing can remove the secrets, so the script is not run.
    let missing = state.join("no-engine-shell");
    fs::write(
        &missing,
        wrapper_with_engine(
            &state,
            PORT,
            REGISTRY_PORT,
            &root.join("gone/boxcop-engine"),
        ),
    )
    .unwrap();
    fs::set_permissions(&missing, fs::Permissions::from_mode(0o755)).unwrap();
    let refused = Command::new(&missing)
        .args(["-c", "echo ran > ./ran.txt"])
        .current_dir(&odd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp_base)
        .env("npm_lifecycle_event", "postinstall")
        .env("npm_package_name", "odd")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!odd.join("ran.txt").exists());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("BoxCop is missing or was moved"));

    // The same probe uncontained succeeds everywhere, so the refusals came from the sandbox.
    fs::remove_file(fixture.join("report.txt")).unwrap();
    assert!(run(&fixture, "fixture", false).success());
    let got = report(&fixture);
    assert!(got.values().all(|v| v == "ok"), "{got:?}");

    runtime.close();
}

#[test]
fn contained_run_hides_npm_credentials_but_keeps_npm_routing() {
    if !sandbox_available() {
        return;
    }
    let (_guard, root) = root("bc-cnpm-");
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=FAKE_NPMRC_TOKEN\n",
    )
    .unwrap();
    package_routing::enable(&home, &root.join("package-protection")).unwrap();
    let mut env = HashMap::new();
    env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    env.insert("NPM_TOKEN".to_string(), "FAKE_ENV_NPM_TOKEN".to_string());
    env.insert(
        "NODE_AUTH_TOKEN".to_string(),
        "FAKE_ENV_NODE_AUTH".to_string(),
    );
    env.insert(
        "npm_config_registry".to_string(),
        "https://user:FAKE_ENV_REGISTRY_PASS@registry.example/".to_string(),
    );
    let cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "{ cat \"$HOME/.npmrc\"; echo; /usr/bin/env; echo USERCONFIG; cat \"$npm_config_userconfig\"; } > out.txt 2>&1"
            .to_string(),
    ];
    let opts = RunOptions {
        home: Some(&home),
        directory: Some(&root.join("state")),
        allow_private: false,
        env: Some(env),
        cwd: Some(&work),
        allow_writes: Vec::new(),
    };
    containment::run(&cmd, &[], opts).unwrap();
    let out = fs::read_to_string(work.join("out.txt")).unwrap();
    assert!(out.contains("Operation not permitted"), "{out}");
    assert!(!out.contains("FAKE"), "{out}");
    let userconfig = out.split("USERCONFIG\n").nth(1).unwrap();
    assert_eq!(
        userconfig,
        format!("registry={}\n", package_routing::REGISTRY)
    );
}

#[test]
fn contained_run_does_not_hang_on_a_fifo_npm_configuration() {
    if !sandbox_available() {
        return;
    }
    let (_guard, root) = root("bc-fifo-");
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let fifo = root.join("npmrc-fifo");
    assert!(Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let mut env = HashMap::new();
    env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    env.insert(
        "npm_config_userconfig".to_string(),
        fifo.to_string_lossy().into_owned(),
    );
    let cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "echo ran > ran.txt".to_string(),
    ];
    let opts = RunOptions {
        home: Some(&home),
        directory: Some(&root.join("state")),
        allow_private: false,
        env: Some(env),
        cwd: Some(&work),
        allow_writes: Vec::new(),
    };
    containment::run(&cmd, &[], opts).unwrap();
    assert!(work.join("ran.txt").exists());
}

#[test]
fn script_env_removes_secrets_writes_the_npm_copy_and_refuses_on_failure() {
    let (_guard, root) = root("bc-senv-");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=FAKE_NPMRC_TOKEN\nregistry=http://127.0.0.1:8794/npm/\n",
    )
    .unwrap();
    let out_file = root.join("npmrc-copy");
    let engine = |args: &[&str]| {
        Command::new(ENGINE_BIN)
            .args(args)
            .current_dir(&root)
            .env_clear()
            .env("HOME", &home)
            .env("NPM_TOKEN", "FAKE_ENV_NPM_TOKEN")
            .env("ODD\nNAME_SECRET", "FAKE_ENV_ODD")
            .env("NOT_UTF8", std::ffi::OsStr::from_bytes(b"\xff\xfe"))
            .env("NPM_CONFIG_USERCONFIG", home.join(".npmrc"))
            .env("KEEP_ME", "kept")
            .output()
            .unwrap()
    };
    let copy = out_file.to_string_lossy().into_owned();
    let ran = engine(&["--script-env", "--npmrc-out", &copy, "--", "/usr/bin/env"]);
    assert!(ran.status.success(), "{ran:?}");
    let env_text = String::from_utf8_lossy(&ran.stdout).into_owned();
    assert!(!env_text.contains("FAKE"), "{env_text}");
    assert!(env_text.contains("KEEP_ME=kept"));
    assert!(env_text.contains("NOT_UTF8="));
    assert!(env_text.contains(&format!("npm_config_userconfig={copy}")));
    assert!(env_text.contains(&format!("NPM_CONFIG_USERCONFIG={copy}")));
    assert_eq!(
        fs::read_to_string(&out_file).unwrap(),
        "registry=http://127.0.0.1:8794/npm/\n"
    );
    assert_eq!(
        fs::metadata(&out_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // The copy is never written over an existing file, and then nothing runs.
    let marker = root.join("ran.txt");
    let touch = format!("echo ran > '{}'", marker.display());
    let refused = engine(&[
        "--script-env",
        "--npmrc-out",
        &copy,
        "--",
        "/bin/sh",
        "-c",
        &touch,
    ]);
    assert!(!refused.status.success());
    assert!(!marker.exists());
    // Malformed arguments and a command that cannot start are failures too.
    assert!(!engine(&["--script-env", "/usr/bin/env"]).status.success());
    assert!(!engine(&["--script-env", "--"]).status.success());
    assert!(!engine(&["--script-env", "--", "/nonexistent/program"])
        .status
        .success());
    // Without --npmrc-out the environment is still filtered.
    let plain = engine(&["--script-env", "--", "/usr/bin/env"]);
    let plain_text = String::from_utf8_lossy(&plain.stdout).into_owned();
    assert!(plain.status.success() && !plain_text.contains("FAKE"));
}

#[test]
fn contained_run_denies_other_npm_configuration_and_refuses_an_oversized_one() {
    if !sandbox_available() {
        return;
    }
    let (_guard, root) = root("bc-cfg-");
    let home = root.join("home");
    let work = root.join("project/sub");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let custom = root.join("custom-npmrc");
    fs::write(&custom, "//u.example/:_authToken=FAKE_CUSTOM_TOKEN\n").unwrap();
    fs::write(
        root.join("project/.npmrc"),
        "//p.example/:_authToken=FAKE_PROJECT_TOKEN\n",
    )
    .unwrap();
    let env = |userconfig: &Path| {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env.insert(
            "Npm_Config_UserConfig".to_string(),
            userconfig.to_string_lossy().into_owned(),
        );
        env
    };
    let script = format!(
        "{{ cat '{}'; cat ../.npmrc; /usr/bin/env; }} > out.txt 2>&1",
        custom.display()
    );
    let cmd = vec!["/bin/sh".to_string(), "-c".to_string(), script];
    let state = root.join("state");
    let opts = |env| RunOptions {
        home: Some(&home),
        directory: Some(&state),
        allow_private: false,
        env: Some(env),
        cwd: Some(&work),
        allow_writes: Vec::new(),
    };
    containment::run(&cmd, &[], opts(env(&custom))).unwrap();
    let out = fs::read_to_string(work.join("out.txt")).unwrap();
    assert!(!out.contains("FAKE"), "{out}");
    assert_eq!(out.matches("Operation not permitted").count(), 2, "{out}");
    assert!(!out.contains("Npm_Config_UserConfig="), "{out}");

    // A configuration too large to copy in full stops the run: a partial copy could
    // lose the registry routing.
    let big = root.join("big-npmrc");
    fs::write(&big, vec![b'#'; 1024 * 1024 + 1]).unwrap();
    fs::remove_file(work.join("out.txt")).unwrap();
    let code = containment::run(&cmd, &[], opts(env(&big))).unwrap();
    assert_eq!(code, containment::UNAVAILABLE);
    assert!(!work.join("out.txt").exists());
}
