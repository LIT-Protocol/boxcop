//! Minimal loopback HTTP/1.x request parser, response writer, and bounded concurrency semaphore.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Most connections one loopback listener serves at once. Each one holds a thread and a
/// file descriptor before its request has been read, so an unbounded count lets any local
/// client (including a contained install script) exhaust the engine's descriptors.
pub const MAX_CONNECTIONS: usize = 128;

/// Pause after a failed `accept()` so a persistent error (such as descriptor exhaustion)
/// cannot spin the accept loop.
pub fn accept_backoff() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}

pub struct Semaphore {
    max: usize,
    used: AtomicUsize,
}

impl Semaphore {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            used: AtomicUsize::new(0),
        }
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<SemaphoreGuard> {
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            if current >= self.max {
                return None;
            }
            match self.used.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(SemaphoreGuard {
                        sem: Arc::clone(self),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

pub struct SemaphoreGuard {
    sem: Arc<Semaphore>,
}

impl Drop for SemaphoreGuard {
    fn drop(&mut self) {
        let mut current = self.sem.used.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(1);
            match self.sem.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn header_count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }
}

pub fn read_http_request<R: Read>(reader: &mut BufReader<R>) -> io::Result<Option<HttpRequest>> {
    let mut line = String::new();
    let n = read_bounded_line(reader, &mut line, 16384)?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.splitn(3, ' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid request line"))?
        .to_string();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid request line"))?
        .to_string();
    let version = parts
        .next()
        .filter(|v| matches!(*v, "HTTP/1.0" | "HTTP/1.1"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid HTTP version"))?
        .to_string();

    let mut headers = Vec::new();
    let mut saw_terminator = false;
    for _ in 0..128 {
        let mut hline = String::new();
        let hn = read_bounded_line(reader, &mut hline, 16384)?;
        if hn == 0 {
            break;
        }
        let htrimmed = hline.trim_end_matches(['\r', '\n']);
        if htrimmed.is_empty() {
            saw_terminator = true;
            break;
        }
        if let Some((k, v)) = htrimmed.split_once(':') {
            let name = k.trim();
            if name.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Malformed header",
                ));
            }
            headers.push((name.to_string(), v.trim().to_string()));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Malformed header",
            ));
        }
    }
    if !saw_terminator {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete or oversized HTTP headers",
        ));
    }
    Ok(Some(HttpRequest {
        method,
        target,
        version,
        headers,
    }))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    limit: usize,
) -> io::Result<usize> {
    let mut bytes = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if bytes.len() + pos + 1 > limit {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Line too long"));
            }
            bytes.extend_from_slice(&buf[..=pos]);
            reader.consume(pos + 1);
            break;
        } else {
            if bytes.len() + buf.len() > limit {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Line too long"));
            }
            let len = buf.len();
            bytes.extend_from_slice(buf);
            reader.consume(len);
        }
    }
    let len = bytes.len();
    let text = String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 in HTTP header"))?;
    out.push_str(&text);
    Ok(len)
}

pub fn default_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

pub fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> io::Result<()> {
    let reason_str = reason.unwrap_or_else(|| default_reason(status));
    write!(writer, "HTTP/1.0 {status} {reason_str}\r\n")?;
    for (k, v) in headers {
        write!(writer, "{k}: {v}\r\n")?;
    }
    write!(writer, "\r\n")?;
    if let Some(b) = body {
        writer.write_all(b)?;
    }
    writer.flush()
}

/// Bind a loopback IPv4 TCP listener without any hostname resolution.
pub fn bind_loopback(port: u16) -> io::Result<(TcpListener, u16)> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let listener = TcpListener::bind(addr)?;
    let actual_port = listener.local_addr()?.port();
    Ok((listener, actual_port))
}

/// Wake a blocking `accept()` on `127.0.0.1:port` during server shutdown.
pub fn wake_loopback(port: u16) {
    let _ = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port));
}
