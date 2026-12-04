//! App-owned local inference runtime management. Only pinned weights leave the bundle;
//! evidence stays on authenticated loopback.

use crate::fs_util::{
    current_uid, flock_exclusive, fstat_fd, is_reg, is_symlink, lstat_path, private_directory,
    random_urlsafe, stat_ctime_ns, stat_mtime_ns,
};
use crate::model_files::{model_directory, try_lock, INSTALL_LOCK, RUNTIME_LOCK, SERVER_LOCK};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const MODEL: &str = "Qwen3.5-4B-Q4_K_M";
pub const MODEL_REVISION: &str = "e87f176479d0855a907a41277aca2f8ee7a09523";
pub const MODEL_SHA256: &str = "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4";
pub const MODEL_BYTES: u64 = 2_740_937_888;
pub const MODEL_URL: &str = "https://huggingface.co/unsloth/Qwen3.5-4B-GGUF/resolve/e87f176479d0855a907a41277aca2f8ee7a09523/Qwen3.5-4B-Q4_K_M.gguf";
pub const DISK_RESERVE_BYTES: u64 = 4_000_000_000;

pub const BUSY: &str =
    "Another copy of BoxCop is already running the triage model. Quit the other copy and try again.";
pub const MISSING: &str = "The triage model runtime is missing from this copy of BoxCop.";
pub const DOWNLOAD_FAILED: &str =
    "The triage model download failed or did not verify. BoxCop will try again in a few minutes.";
pub const FAILED: &str =
    "The triage model could not be started. BoxCop will try again in a few minutes.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InferenceError {
    Setup(String),
    Io(String),
    Runtime(String),
}

impl std::fmt::Display for InferenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InferenceError::Setup(s) | InferenceError::Io(s) | InferenceError::Runtime(s) => {
                f.write_str(s)
            }
        }
    }
}

impl std::error::Error for InferenceError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InferenceStatus {
    pub state: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub message: Option<String>,
}

pub type DiskUsageFn = Arc<dyn Fn(&Path) -> Result<u64, std::io::Error> + Send + Sync>;

fn default_disk_free(path: &Path) -> Result<u64, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

fn gigabytes(count: u64) -> String {
    format!("{:.1} GB", (count as f64) / 1_000_000_000.0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: i64,
    mtime_ns: i128,
    ctime_ns: i128,
}

fn file_identity(path: &Path) -> Result<FileIdentity, std::io::Error> {
    let info = lstat_path(path)?;
    Ok(FileIdentity {
        dev: info.st_dev as u64,
        ino: info.st_ino as u64,
        size: info.st_size as i64,
        mtime_ns: stat_mtime_ns(&info),
        ctime_ns: stat_ctime_ns(&info),
    })
}

struct Inner {
    closed: bool,
    runtime_lock: Option<OwnedFd>,
    download: Option<Child>,
    server: Option<Child>,
    verified: Option<FileIdentity>,
    retry_at: Option<Instant>,
    status: InferenceStatus,
    port: Option<u16>,
}

pub struct LocalInference {
    pub directory: PathBuf,
    pub executable: PathBuf,
    pub reserve_bytes: u64,
    pub model_bytes: u64,
    pub model_sha256: String,
    pub model_url: String,
    disk_free: DiskUsageFn,
    key: String,
    inner: Mutex<Inner>,
    closed_cv: Condvar,
}

impl LocalInference {
    pub fn new(
        directory: Option<PathBuf>,
        executable: Option<PathBuf>,
        reserve_bytes: u64,
        disk_free: Option<DiskUsageFn>,
    ) -> Self {
        let exe = executable.unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| {
                    p.parent()
                        .and_then(|d| d.parent())
                        .map(|p| p.join("inference/llama-server"))
                })
                .unwrap_or_else(|| PathBuf::from(".local/inference/llama-server"))
        });
        Self {
            directory: directory.unwrap_or_else(model_directory),
            executable: exe,
            reserve_bytes,
            model_bytes: MODEL_BYTES,
            model_sha256: MODEL_SHA256.to_string(),
            model_url: MODEL_URL.to_string(),
            disk_free: disk_free.unwrap_or_else(|| Arc::new(default_disk_free)),
            key: random_urlsafe(32),
            inner: Mutex::new(Inner {
                closed: false,
                runtime_lock: None,
                download: None,
                server: None,
                verified: None,
                retry_at: None,
                status: InferenceStatus {
                    state: "waiting".to_string(),
                    downloaded_bytes: 0,
                    total_bytes: MODEL_BYTES,
                    message: None,
                },
                port: None,
            }),
            closed_cv: Condvar::new(),
        }
    }

    pub fn with_model_spec(mut self, sha256: String, bytes: u64, url: String) -> Self {
        self.model_sha256 = sha256;
        self.model_bytes = bytes;
        self.model_url = url;
        self.inner.lock().unwrap().status.total_bytes = bytes;
        self
    }

    pub fn status(&self) -> InferenceStatus {
        self.inner.lock().unwrap().status.clone()
    }

    fn set_status(&self, state: &str, downloaded: u64, message: Option<String>) {
        let mut guard = self.inner.lock().unwrap();
        guard.status = InferenceStatus {
            state: state.to_string(),
            downloaded_bytes: downloaded,
            total_bytes: self.model_bytes,
            message,
        };
    }

    fn check_open(&self) -> Result<(), InferenceError> {
        if self.inner.lock().unwrap().closed {
            Err(InferenceError::Runtime("Inference stopped".into()))
        } else {
            Ok(())
        }
    }

    fn wait_or_closed(&self, dur: Duration) -> bool {
        let guard = self.inner.lock().unwrap();
        if guard.closed {
            return true;
        }
        let (guard, _) = self.closed_cv.wait_timeout(guard, dur).unwrap();
        guard.closed
    }

    pub fn close(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.closed = true;
        self.closed_cv.notify_all();
        if let Some(mut child) = guard.download.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = guard.server.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        guard.runtime_lock = None;
    }

    fn release_lock(&self) {
        self.inner.lock().unwrap().runtime_lock = None;
    }

    fn stop_orphan(&self) {
        let lock_path = self.directory.join(SERVER_LOCK);
        let Ok(raw) = fs::read_to_string(&lock_path) else {
            return;
        };
        let prefix: String = raw.chars().take(16).collect();
        let Ok(pid) = prefix.trim().parse::<i32>() else {
            return;
        };
        let Ok(output) = Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "uid=", "-o", "comm="])
            .output()
        else {
            return;
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut parts = stdout.trim().splitn(2, char::is_whitespace);
        let Some(uid_str) = parts.next() else { return };
        let Some(comm) = parts.next() else { return };
        let Ok(uid) = uid_str.trim().parse::<u32>() else {
            return;
        };
        let comm_name = Path::new(comm.trim())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let exe_name = self
            .executable
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if uid == current_uid() && !exe_name.is_empty() && comm_name == exe_name {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }

    pub fn claim(&self) -> Result<OwnedFd, InferenceError> {
        private_directory(&self.directory).map_err(|e| InferenceError::Io(e.to_string()))?;
        {
            let mut guard = self.inner.lock().unwrap();
            if guard.closed {
                return Err(InferenceError::Runtime("Inference stopped".into()));
            }
            if guard.runtime_lock.is_none() {
                let lock = try_lock(&self.directory.join(RUNTIME_LOCK))
                    .map_err(|e| InferenceError::Io(e.to_string()))?;
                guard.runtime_lock = lock;
            }
            if guard.runtime_lock.is_none() {
                return Err(InferenceError::Setup(BUSY.to_string()));
            }
        }
        let server_lock_path = self.directory.join(SERVER_LOCK);
        let mut fd = try_lock(&server_lock_path).map_err(|e| InferenceError::Io(e.to_string()))?;
        if fd.is_none() {
            self.stop_orphan();
            let deadline = Instant::now() + Duration::from_secs(5);
            while fd.is_none() && Instant::now() < deadline {
                if self.wait_or_closed(Duration::from_millis(100)) {
                    return Err(InferenceError::Runtime("Inference stopped".into()));
                }
                fd = try_lock(&server_lock_path).map_err(|e| InferenceError::Io(e.to_string()))?;
            }
            if fd.is_none() {
                return Err(InferenceError::Setup(BUSY.to_string()));
            }
        }
        Ok(fd.unwrap())
    }

    fn is_valid_model(&self, path: &Path) -> Result<bool, InferenceError> {
        let Ok(st) = lstat_path(path) else {
            return Ok(false);
        };
        if is_symlink(st.st_mode) || !is_reg(st.st_mode) || (st.st_size as u64) != self.model_bytes
        {
            return Ok(false);
        }
        self.set_status("verifying", 0, None);
        let mut file = File::open(path).map_err(|e| InferenceError::Io(e.to_string()))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            self.check_open()?;
            let n = file
                .read(&mut buf)
                .map_err(|e| InferenceError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()) == self.model_sha256)
    }

    pub fn ensure_model(&self) -> Result<PathBuf, InferenceError> {
        private_directory(&self.directory).map_err(|e| InferenceError::Io(e.to_string()))?;
        let mut cur = Some(self.directory.as_path());
        while let Some(p) = cur {
            if let Ok(st) = lstat_path(p) {
                if is_symlink(st.st_mode) {
                    return Err(InferenceError::Runtime("Invalid model directory".into()));
                }
            }
            cur = p.parent().filter(|parent| !parent.as_os_str().is_empty());
        }
        fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))
            .map_err(|e| InferenceError::Io(e.to_string()))?;

        let target = self.directory.join(format!("{}.gguf", self.model_sha256));
        {
            let verified = self.inner.lock().unwrap().verified.clone();
            if let Some(id) = verified {
                if let Ok(cur_id) = file_identity(&target) {
                    if cur_id == id {
                        return Ok(target);
                    }
                }
            }
        }

        let install_lock_path = self.directory.join(INSTALL_LOCK);
        let c_lock = CString::new(install_lock_path.as_os_str().as_bytes())
            .map_err(|_| InferenceError::Runtime("Invalid lock path".into()))?;
        let raw_fd = unsafe {
            libc::open(
                c_lock.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            return Err(InferenceError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let _lock_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        loop {
            match flock_exclusive(_lock_fd.as_raw_fd(), true) {
                Ok(()) => break,
                Err(_) => {
                    self.set_status("waiting_for_download", 0, None);
                    if self.wait_or_closed(Duration::from_millis(200)) {
                        return Err(InferenceError::Runtime("Inference stopped".into()));
                    }
                }
            }
        }

        if !self.is_valid_model(&target)? {
            let partial = self.directory.join("download.part");
            let _ = fs::remove_file(&partial);
            let free =
                (self.disk_free)(&self.directory).map_err(|e| InferenceError::Io(e.to_string()))?;
            let needed = self.model_bytes.saturating_add(self.reserve_bytes);
            if free < needed {
                return Err(InferenceError::Setup(format!(
                    "Not enough free disk space to download the triage model. It needs {} free (a {} download plus {} left over) and {} is available.",
                    gigabytes(needed),
                    gigabytes(self.model_bytes),
                    gigabytes(self.reserve_bytes),
                    gigabytes(free)
                )));
            }
            self.set_status("downloading", 0, None);
            let download_res = self.download_to_partial(&partial, &target);
            {
                let mut guard = self.inner.lock().unwrap();
                if let Some(mut child) = guard.download.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            let _ = fs::remove_file(&partial);
            download_res?;
        }

        let id = file_identity(&target).map_err(|e| InferenceError::Io(e.to_string()))?;
        self.inner.lock().unwrap().verified = Some(id);
        Ok(target)
    }

    fn download_to_partial(&self, partial: &Path, target: &Path) -> Result<(), InferenceError> {
        let mut child = {
            let mut guard = self.inner.lock().unwrap();
            if guard.closed {
                return Err(InferenceError::Runtime("Inference stopped".into()));
            }
            let child = Command::new("/usr/bin/curl")
                .args([
                    "--disable",
                    "--fail",
                    "--location",
                    "--silent",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "15",
                    "--max-time",
                    "3600",
                    "--speed-time",
                    "60",
                    "--speed-limit",
                    "1024",
                    &self.model_url,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| InferenceError::Io(e.to_string()))?;
            guard.download = None;
            child
        };
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| InferenceError::Setup(DOWNLOAD_FAILED.into()))?;
        let c_part = CString::new(partial.as_os_str().as_bytes())
            .map_err(|_| InferenceError::Runtime("Invalid partial path".into()))?;
        let fd = unsafe {
            libc::open(
                c_part.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InferenceError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let mut out = unsafe { File::from_raw_fd(fd) };
        let mut hasher = Sha256::new();
        let mut count: u64 = 0;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            self.check_open()?;
            let n = stdout
                .read(&mut buf)
                .map_err(|_| InferenceError::Setup(DOWNLOAD_FAILED.into()))?;
            if n == 0 {
                break;
            }
            count += n as u64;
            if count > self.model_bytes {
                let _ = child.kill();
                let _ = child.wait();
                return Err(InferenceError::Setup(DOWNLOAD_FAILED.into()));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| InferenceError::Io(e.to_string()))?;
            self.set_status("downloading", count, None);
        }
        out.flush().map_err(|e| InferenceError::Io(e.to_string()))?;
        out.sync_all()
            .map_err(|e| InferenceError::Io(e.to_string()))?;
        drop(out);
        let status = child
            .wait()
            .map_err(|e| InferenceError::Io(e.to_string()))?;
        if !status.success()
            || count != self.model_bytes
            || hex::encode(hasher.finalize()) != self.model_sha256
        {
            return Err(InferenceError::Setup(DOWNLOAD_FAILED.into()));
        }
        self.check_open()?;
        fs::rename(partial, target).map_err(|e| InferenceError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn request(
        &self,
        path: &str,
        body: Option<&Value>,
        timeout_secs: u64,
    ) -> Result<Value, InferenceError> {
        let port = self
            .inner
            .lock()
            .unwrap()
            .port
            .ok_or_else(|| InferenceError::Runtime("Inference server not started".into()))?;
        let url = format!("http://127.0.0.1:{port}{path}");
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(timeout_secs))
            .build();
        let req = if body.is_some() {
            agent.post(&url)
        } else {
            agent.get(&url)
        }
        .set("Content-Type", "application/json")
        .set("Authorization", &format!("Bearer {}", self.key));

        let resp = if let Some(b) = body {
            let encoded =
                serde_json::to_vec(b).map_err(|e| InferenceError::Runtime(e.to_string()))?;
            req.send_bytes(&encoded)
        } else {
            req.call()
        }
        .map_err(|e| InferenceError::Io(e.to_string()))?;

        let mut raw = Vec::new();
        resp.into_reader()
            .take(16385)
            .read_to_end(&mut raw)
            .map_err(|e| InferenceError::Io(e.to_string()))?;
        if raw.len() > 16384 {
            return Err(InferenceError::Runtime(
                "Oversized inference response".into(),
            ));
        }
        serde_json::from_slice(&raw).map_err(|e| InferenceError::Runtime(e.to_string()))
    }

    fn start_server(&self, model: &Path) -> Result<(), InferenceError> {
        {
            let mut guard = self.inner.lock().unwrap();
            if let Some(ref mut child) = guard.server {
                if child.try_wait().ok().flatten().is_none() {
                    return Ok(());
                }
            }
        }
        let inherited = self.claim()?;
        self.set_status("loading", 0, None);
        let port = {
            let listener =
                TcpListener::bind("127.0.0.1:0").map_err(|e| InferenceError::Io(e.to_string()))?;
            listener
                .local_addr()
                .map_err(|e| InferenceError::Io(e.to_string()))?
                .port()
        };
        self.inner.lock().unwrap().port = Some(port);

        // Clear CLOEXEC on `inherited` so llama-server keeps the server.lock flock open.
        let inherited_raw = inherited.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(inherited_raw, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(inherited_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
        }

        let mut cmd = Command::new(&self.executable);
        cmd.args([
            "--model",
            &model.to_string_lossy(),
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--ctx-size",
            "16384",
            "--parallel",
            "1",
            "--threads",
            "4",
            "--n-gpu-layers",
            "auto",
            "--no-webui",
            "--no-agent",
            "--no-webui-mcp-proxy",
            "--no-slots",
            "--cache-ram",
            "0",
            "--sleep-idle-seconds",
            "120",
            "--jinja",
            "--chat-template-kwargs",
            r#"{"enable_thinking":false}"#,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear();

        for (k, v) in std::env::vars() {
            if !k.starts_with("LLAMA_")
                && !k.starts_with("GGML_")
                && !k.starts_with("DYLD_")
                && !k.starts_with("LD_")
            {
                cmd.env(k, v);
            }
        }
        cmd.env("LLAMA_API_KEY", &self.key);

        let child = {
            let mut guard = self.inner.lock().unwrap();
            if guard.closed {
                return Err(InferenceError::Runtime("Inference stopped".into()));
            }
            // SAFETY: pre_exec does nothing unsafe; inherited fd has CLOEXEC cleared.
            let _ = unsafe { cmd.pre_exec(|| Ok(())) };
            let child = cmd.spawn().map_err(|e| InferenceError::Io(e.to_string()))?;
            let pid_bytes = child.id().to_string();
            unsafe {
                libc::ftruncate(inherited_raw, 0);
                libc::pwrite(
                    inherited_raw,
                    pid_bytes.as_ptr() as *const libc::c_void,
                    pid_bytes.len(),
                    0,
                );
            }
            guard.server = Some(child);
            guard.server.as_ref().unwrap().id()
        };
        let _ = child;
        drop(inherited);

        let deadline = Instant::now() + Duration::from_secs(180);
        while Instant::now() < deadline {
            self.check_open()?;
            {
                let mut guard = self.inner.lock().unwrap();
                if let Some(ref mut srv) = guard.server {
                    if srv.try_wait().ok().flatten().is_some() {
                        return Err(InferenceError::Runtime("Inference engine exited".into()));
                    }
                }
            }
            if let Ok(health) = self.request("/health", None, 1) {
                if health.get("status").and_then(|v| v.as_str()) == Some("ok") {
                    return Ok(());
                }
            }
            if self.wait_or_closed(Duration::from_millis(250)) {
                return Err(InferenceError::Runtime("Inference stopped".into()));
            }
        }
        {
            let mut guard = self.inner.lock().unwrap();
            if let Some(mut srv) = guard.server.take() {
                let _ = srv.kill();
                let _ = srv.wait();
            }
        }
        Err(InferenceError::Io("Inference engine startup".into()))
    }

    pub fn prepare(&self) -> Result<(), InferenceError> {
        self.check_open()?;
        if let Some(retry_at) = self.inner.lock().unwrap().retry_at {
            if Instant::now() < retry_at {
                return Err(InferenceError::Runtime("Inference retry pending".into()));
            }
        }
        let res = (|| -> Result<(), InferenceError> {
            if !self.executable.is_file() {
                return Err(InferenceError::Setup(MISSING.to_string()));
            }
            let model = self.ensure_model()?;
            self.check_open()?;
            self.start_server(&model)?;
            self.set_status("ready", 0, None);
            Ok(())
        })();
        if let Err(ref err) = res {
            self.mark_failed(Some(err));
        }
        res
    }

    pub fn chat(&self, messages: Value, schema: Value) -> Result<String, InferenceError> {
        self.prepare()?;
        let body = json!({
            "messages": messages,
            "stream": false,
            "temperature": 0,
            "max_tokens": 900,
            "chat_template_kwargs": {"enable_thinking": false},
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "workflow",
                    "strict": true,
                    "schema": schema
                }
            }
        });
        let res = (|| -> Result<String, InferenceError> {
            let envelope = self.request("/v1/chat/completions", Some(&body), 180)?;
            let choice = envelope
                .get("choices")
                .and_then(|c| c.as_array())
                .and_then(|arr| arr.first())
                .ok_or_else(|| InferenceError::Runtime("Missing completion choice".into()))?;
            if choice.get("finish_reason").and_then(|v| v.as_str()) != Some("stop") {
                return Err(InferenceError::Runtime("Incomplete inference".into()));
            }
            choice
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| InferenceError::Runtime("Missing message content".into()))
        })();
        if res.is_err() {
            self.mark_failed(None);
        }
        res
    }

    pub fn mark_failed(&self, error: Option<&InferenceError>) {
        let msg = match error {
            Some(InferenceError::Setup(s)) => s.clone(),
            _ => FAILED.to_string(),
        };
        self.set_status("error", 0, Some(msg));
        let mut guard = self.inner.lock().unwrap();
        guard.retry_at = Some(Instant::now() + Duration::from_secs(300));
        if let Some(mut srv) = guard.server.take() {
            let _ = srv.kill();
            let _ = srv.wait();
        }
        drop(guard);
        self.release_lock();
    }

    pub fn verify_lock_fd_regular(fd: &OwnedFd) -> bool {
        fstat_fd(fd.as_raw_fd())
            .map(|st| is_reg(st.st_mode))
            .unwrap_or(false)
    }
}
