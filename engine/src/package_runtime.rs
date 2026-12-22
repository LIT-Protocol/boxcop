//! Registry protection runtime owned by the BoxCop engine.

use crate::event_log::EventLog;
use crate::fs_util::{atomic_write, create_private_new, home_dir};
use crate::local_package_policy::state_directory;
use crate::package_channel::{
    bootstrap_store, bundled_channel, retired_public_keys, rotate_store, KEY_MISMATCH,
};
use crate::package_exceptions::{normalize_release, ExceptionError, Exceptions};
use crate::package_intelligence::PolicyStore;
use crate::package_proxy::{
    firewall_status_json, is_self_test, refresh, Firewall, RegistryServer, ReleaseAgeSettings,
    UpstreamClient,
};
use crate::package_routing;
use crate::package_scripts::{
    acquire_control_lock, tighten_private_dir, try_lock_existing_control, ControlServer,
};
use crate::security_events::FIREWALL_LOG;
use base64::Engine as _;
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread;
use std::time::Duration;

const FEED_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);

pub type RefreshHook = Arc<dyn Fn(&RwLock<PolicyStore>, &str) + Send + Sync>;

struct RuntimeState {
    busy: bool,
    message: String,
    server: Option<Arc<RegistryServer>>,
    control: Option<ControlServer>,
    store: Option<Arc<RwLock<PolicyStore>>>,
    updater_started: bool,
    closed: bool,
    initialized: bool,
}

pub struct PackageRuntime {
    pub home: PathBuf,
    pub directory: PathBuf,
    pub channel: Option<Value>,
    pub port: u16,
    pub exceptions: Arc<Exceptions>,
    pub release_age: Arc<ReleaseAgeSettings>,
    upstream: Option<Arc<dyn UpstreamClient>>,
    refresh_hook: Option<RefreshHook>,
    state: Mutex<RuntimeState>,
    closed_cv: Condvar,
}

impl Default for PackageRuntime {
    fn default() -> Self {
        Self::new(None, None, None, 0)
    }
}

impl PackageRuntime {
    pub fn new(
        home: Option<PathBuf>,
        directory: Option<PathBuf>,
        channel: Option<Option<Value>>,
        port: u16,
    ) -> Self {
        let home = home.unwrap_or_else(home_dir);
        let directory = directory.unwrap_or_else(state_directory);
        let ch = match channel {
            Some(explicit) => explicit,
            None => bundled_channel().ok().flatten(),
        };
        let message = if ch.is_some() {
            "Ready to enable".to_string()
        } else {
            "Feed not configured in this build".to_string()
        };
        let exceptions = Arc::new(Exceptions::new(&directory));
        let release_age = Arc::new(ReleaseAgeSettings::in_directory(&directory));
        Self {
            home,
            directory,
            channel: ch,
            port,
            exceptions,
            release_age,
            upstream: None,
            refresh_hook: None,
            state: Mutex::new(RuntimeState {
                busy: false,
                message,
                server: None,
                control: None,
                store: None,
                updater_started: false,
                closed: false,
                initialized: false,
            }),
            closed_cv: Condvar::new(),
        }
    }

    pub fn with_upstream(mut self, upstream: Arc<dyn UpstreamClient>) -> Self {
        self.upstream = Some(upstream);
        self
    }

    pub fn with_refresh_hook(mut self, hook: RefreshHook) -> Self {
        self.refresh_hook = Some(hook);
        self
    }

    fn lock_state(&self) -> MutexGuard<'_, RuntimeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn has_server(&self) -> bool {
        self.lock_state().server.is_some()
    }

    pub fn server_port(&self) -> Option<u16> {
        self.lock_state().server.as_ref().map(|s| s.port)
    }

    pub fn status(&self, exception_error: Option<String>) -> Value {
        let st = self.lock_state();
        let available = st.server.is_some() && !st.closed;
        let routing_res = match st.server.as_ref().filter(|_| !st.closed) {
            Some(srv) => package_routing::status_for_port(&self.home, srv.port),
            None => package_routing::status(&self.home),
        };
        let (routed, configured) = match routing_res {
            Ok(r) => (r.managed, r.configured),
            Err(_) => (true, false),
        };
        let policy = st
            .store
            .as_ref()
            .map(|s| s.read().unwrap_or_else(|e| e.into_inner()).status())
            .unwrap_or_else(|| json!({}));
        let mut message = st.message.clone();
        if !st.busy && available && configured {
            message = "npm and pnpm protection enabled in BoxCop".to_string();
        } else if !st.busy && routed && !available && message == "Ready to enable" {
            message =
                "Package routing is enabled, but BoxCop protection needs to be started".to_string();
        }
        let exceptions = self.exceptions.read();
        json!({
            "configured": self.channel.is_some(),
            "routed": routed,
            "active": available && configured,
            "busy": st.busy,
            "summary": message,
            "stale": policy.get("stale").and_then(|v| v.as_bool()).unwrap_or(true),
            "generated_at": policy.get("generated_at").cloned().unwrap_or(Value::Null),
            "update_error": policy.get("update_error").cloned().unwrap_or(Value::Null),
            "exceptions": exceptions,
            "exception_error": exception_error,
            "npm_min_release_age_hours": self.release_age.min_age_hours(),
        })
    }

    fn apply_exception(
        &self,
        operation: &str,
        ecosystem: Option<&str>,
        package: Option<&str>,
        version: Option<&str>,
    ) -> Option<String> {
        let (Some(eco), Some(pkg), Some(ver)) = (ecosystem, package, version) else {
            return Some("That is not a valid package release.".to_string());
        };
        if operation == "allow" {
            if is_self_test(eco, pkg) {
                return Some("The BoxCop test package cannot be allowed.".to_string());
            }
            let store_opt = self.lock_state().store.clone();
            let Some(store_lock) = store_opt else {
                return Some("Turn on the install gate before allowing a release.".to_string());
            };
            let decision = {
                let guard = store_lock.read().unwrap_or_else(|e| e.into_inner());
                let Some(ref policy) = guard.policy else {
                    return Some("Turn on the install gate before allowing a release.".to_string());
                };
                policy.assess(eco, pkg, ver)["decision"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string()
            };
            if decision == "block" {
                return Some("Confirmed malware cannot be allowed.".to_string());
            }
            if decision != "review" {
                if normalize_release(eco, pkg, ver).is_err() {
                    return Some("That is not a valid package release.".to_string());
                }
                return Some(
                    "This release is not on the malware list, so there is nothing to allow."
                        .to_string(),
                );
            }
        }
        match self.exceptions.change(operation, eco, pkg, ver) {
            Ok(_) => None,
            Err(ExceptionError::Overflow(_)) => {
                Some("Too many allowed releases. Remove one first.".to_string())
            }
            Err(ExceptionError::Invalid(_)) => {
                Some("That is not a valid package release.".to_string())
            }
            Err(ExceptionError::Io(_)) => {
                Some("The allowed-release list could not be saved.".to_string())
            }
        }
    }

    pub fn command(
        self: &Arc<Self>,
        operation: &str,
        ecosystem: Option<&str>,
        package: Option<&str>,
        version: Option<&str>,
    ) -> Value {
        self.command_with_age(operation, ecosystem, package, version, None)
    }

    pub fn command_with_age(
        self: &Arc<Self>,
        operation: &str,
        ecosystem: Option<&str>,
        package: Option<&str>,
        version: Option<&str>,
        npm_min_release_age_hours: Option<u32>,
    ) -> Value {
        if operation == "set_release_age" {
            let err = match npm_min_release_age_hours {
                Some(hours) => self.release_age.set_npm_min_age_hours(hours).err(),
                None => Some("Invalid minimum release age.".to_string()),
            };
            return self.status(err);
        }
        if matches!(operation, "allow" | "revoke") {
            let err = self.apply_exception(operation, ecosystem, package, version);
            return self.status(err);
        }
        let mut effective_op = operation;
        let should_spawn = {
            let mut st = self.lock_state();
            if effective_op == "status" && !st.initialized {
                st.initialized = true;
                if package_routing::status(&self.home).is_ok_and(|r| r.managed) {
                    effective_op = "enable";
                }
            }
            if effective_op != "status" && !st.busy && !st.closed {
                st.busy = true;
                st.message = if effective_op == "enable" {
                    "Starting package protection…".to_string()
                } else {
                    "Disabling package routing…".to_string()
                };
                true
            } else {
                false
            }
        };
        if should_spawn {
            let rt = self.clone();
            let op_owned = effective_op.to_string();
            let _ = thread::Builder::new()
                .name("boxcop-package-action".to_string())
                .spawn(move || rt.run_action(&op_owned));
        }
        self.status(None)
    }

    fn run_action(self: &Arc<Self>, operation: &str) {
        if self.lock_state().closed {
            self.lock_state().busy = false;
            return;
        }
        let res = if operation == "disable" {
            let offline_lock = if self.has_server() {
                Ok(None)
            } else {
                try_lock_existing_control(
                    &self.directory,
                    "package-protection",
                    "package protection",
                )
            };
            offline_lock.and_then(|_lock| {
                package_routing::disable(&self.home, &self.directory).map(|()| {
                    self.stop_server();
                    self.lock_state().message = "Package routing disabled".to_string();
                })
            })
        } else {
            self.enable_inner()
        };
        if let Err(err) = res {
            let mut st = self.lock_state();
            st.message = err;
        }
        self.lock_state().busy = false;
    }

    fn enable_inner(self: &Arc<Self>) -> Result<(), String> {
        let Some(ref channel) = self.channel else {
            return Err("This build has no provisioned package feed".into());
        };
        let public = base64::engine::general_purpose::STANDARD
            .decode(channel["public_key"].as_str().unwrap_or(""))
            .map_err(|_| "Invalid package feed public key".to_string())?;
        // Validate and tighten the state directory before reading pins, rotating, or
        // touching routing so a symlinked directory can never be mutated.
        tighten_private_dir(&self.directory, "package-protection")?;
        if let Some(existing_port) = self.lock_state().server.as_ref().map(|s| s.port) {
            package_routing::enable_for_port(&self.home, &self.directory, existing_port)?;
            return Ok(());
        }
        // Acquire exclusive ownership before any key rotation, store bootstrap, or key creation.
        let sock_path = self.directory.join("control.sock");
        let control_lock = acquire_control_lock(&sock_path, "package protection")?;
        let pin = self.directory.join("public.key");
        let mut rotated = None;
        if pin.exists() {
            let existing = fs::read(&pin).map_err(|e| e.to_string())?;
            if existing != public {
                if !retired_public_keys(channel).contains(&existing) {
                    return Err(KEY_MISMATCH.into());
                }
                // This build replaces the key this Mac was pinned to.
                self.lock_state().message =
                    "Moving to the new malware list signing key…".to_string();
                rotated = Some(Arc::new(RwLock::new(rotate_store(
                    channel,
                    &self.directory,
                )?)));
            }
        }
        let existing_store = rotated.or_else(|| self.lock_state().store.clone());
        let mut store = match existing_store {
            Some(s) => s,
            None => Arc::new(RwLock::new(PolicyStore::open(
                self.directory.join("policy.json"),
                public.clone(),
            )?)),
        };
        let min_seq = channel["minimum_sequence"].as_i64().unwrap_or(1);
        let needs_bootstrap = {
            let guard = store.read().unwrap_or_else(|e| e.into_inner());
            guard.policy.as_ref().is_none_or(|p| p.sequence() < min_seq)
        };
        if needs_bootstrap {
            self.lock_state().message = "Downloading and verifying the malware list…".to_string();
            store = Arc::new(RwLock::new(bootstrap_store(channel, &self.directory)?));
        }
        if !pin.exists() {
            atomic_write(&pin, &public).map_err(|e| e.to_string())?;
        }
        let key_path = self.directory.join("artifact-link.key");
        if !key_path.exists() {
            if let Ok(mut f) = create_private_new(&key_path, 0o600) {
                let mut secret_bytes = [0u8; 32];
                SysRng
                    .try_fill_bytes(&mut secret_bytes)
                    .expect("operating system randomness unavailable");
                let _ = f.write_all(&secret_bytes);
            }
        }
        let secret = fs::read(&key_path).map_err(|e| e.to_string())?;
        if secret.len() != 32 {
            return Err("Invalid package artifact key".into());
        }
        let firewall = Arc::new(
            Firewall::new(
                store.clone(),
                secret,
                self.upstream.clone(),
                Some(EventLog::new(self.directory.join(FIREWALL_LOG))),
                Some(self.exceptions.clone()),
            )
            .with_release_age_settings(self.release_age.clone()),
        );
        let server = match RegistryServer::start(firewall.clone(), self.port) {
            Ok(srv) => Arc::new(srv),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(format!(
                    "Port {} is already in use; close the other instance of BoxCop and retry",
                    self.port
                ));
            }
            Err(e) => {
                return Err(format!(
                    "Package protection failed ({}). Retry or disable routing.",
                    e
                ));
            }
        };
        let fw_for_status = firewall.clone();
        let control = match ControlServer::start_registry_with_lock(
            sock_path,
            server.identity(),
            Arc::new(move || firewall_status_json(&fw_for_status)),
            control_lock,
        ) {
            Ok(ctrl) => ctrl,
            Err(err) => {
                server.shutdown();
                return Err(err);
            }
        };
        let start_updater = {
            let mut st = self.lock_state();
            if st.closed {
                control.shutdown();
                server.shutdown();
                return Ok(());
            }
            if let Err(err) =
                package_routing::enable_for_port(&self.home, &self.directory, server.port)
            {
                control.shutdown();
                server.shutdown();
                return Err(err);
            }
            st.server = Some(server);
            st.control = Some(control);
            st.store = Some(store);
            st.message = "npm and pnpm protection enabled in BoxCop".to_string();
            if !st.updater_started {
                st.updater_started = true;
                true
            } else {
                false
            }
        };
        if start_updater {
            let rt = self.clone();
            let _ = thread::Builder::new()
                .name("boxcop-package-updater".to_string())
                .spawn(move || rt.update_loop());
        }
        Ok(())
    }

    fn update_loop(&self) {
        let Some(ref channel) = self.channel else {
            return;
        };
        let url = channel["url"].as_str().unwrap_or("").to_string();
        loop {
            let store_opt = {
                let st = self.lock_state();
                if st.closed {
                    return;
                }
                if st.server.is_some() {
                    st.store.clone()
                } else {
                    None
                }
            };
            if let Some(store) = store_opt {
                if let Some(ref hook) = self.refresh_hook {
                    hook(&store, &url);
                } else {
                    let _ = refresh(&store, &url);
                }
            }
            let st = self.lock_state();
            if st.closed {
                return;
            }
            let (st, _) = self
                .closed_cv
                .wait_timeout(st, FEED_REFRESH_INTERVAL)
                .unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return;
            }
        }
    }

    fn stop_server(&self) {
        let (ctrl, srv) = {
            let mut st = self.lock_state();
            (st.control.take(), st.server.take())
        };
        if let Some(c) = ctrl {
            c.shutdown();
        }
        if let Some(s) = srv {
            s.shutdown();
        }
    }

    pub fn close(&self) {
        {
            let mut st = self.lock_state();
            st.closed = true;
            self.closed_cv.notify_all();
        }
        self.stop_server();
    }
}
