//! Serves pages on this machine's loopback address, on a port the system picks, one request at a
//! time.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const POLL: Duration = Duration::from_millis(10);
const READ_LIMIT: Duration = Duration::from_secs(10);
const MOST_HEAD_BYTES: usize = 16 * 1024;

/// One answer: its status and its HTML page, empty for none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub status: u16,
    pub html: Vec<u8>,
}

/// A server on 127.0.0.1 that answers each GET with the page its handler gives, until it is dropped.
pub struct LoopbackServer {
    port: u16,
    stop: Arc<AtomicBool>,
    serving: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    /// Start serving on 127.0.0.1, handing each GET's path and query and the port to the handler.
    pub fn start<F>(answer: F) -> io::Result<LoopbackServer>
    where
        F: Fn(&str, u16) -> Page + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let serving = thread::spawn(move || serve(&listener, port, &stopped, &answer));
        Ok(LoopbackServer { port, stop, serving: Some(serving) })
    }

    /// Return the port the system picked.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(serving) = self.serving.take() {
            let _ = serving.join();
        }
    }
}

/// Accept requests one at a time until told to stop.
fn serve(listener: &TcpListener, port: u16, stop: &AtomicBool, answer: &dyn Fn(&str, u16) -> Page) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = answered(stream, port, answer);
            }
            Err(_) => thread::sleep(POLL),
        }
    }
}

/// Read one request's head and write the handler's page back, closing the connection after it.
fn answered(mut stream: TcpStream, port: u16, answer: &dyn Fn(&str, u16) -> Page) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(READ_LIMIT))?;
    let head = request_head(&mut stream)?;
    let first_line = head.lines().next().unwrap_or_default();
    let mut words = first_line.split(' ');
    let page = match (words.next(), words.next()) {
        (Some("GET"), Some(target)) => answer(target, port),
        (Some(_), Some(_)) => Page { status: 501, html: Vec::new() },
        _ => Page { status: 400, html: Vec::new() },
    };
    stream.write_all(&response_bytes(&page))?;
    stream.flush()
}

/// Read up to the blank line that ends a request's head.
fn request_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") && head.len() < MOST_HEAD_BYTES {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Write a page in HTTP/1.0 form.
fn response_bytes(page: &Page) -> Vec<u8> {
    let reason = match page.status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        501 => "Not Implemented",
        _ => "",
    };
    let mut head = format!("HTTP/1.0 {} {reason}\r\n", page.status);
    if !page.html.is_empty() {
        head.push_str("Content-Type: text/html; charset=utf-8\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", page.html.len()));
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&page.html);
    bytes
}
