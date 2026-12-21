//! A GitHub API stand-in on this machine's loopback, for tests: each request is sent over plain HTTP
//! to a small server that records it and answers from a script.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use saw_platform::network::github::API;
use saw_platform::network::{NetworkError, Request, Response};

/// One scripted answer: its status, its headers and its body.
pub type ScriptedAnswer = (u16, Vec<(String, String)>, String);

/// One request the stand-in received: its method, path, headers and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The stand-in: its address, what it received, and its server thread.
pub struct LoopbackGithub {
    address: String,
    received: Arc<Mutex<Vec<Received>>>,
    server: Option<JoinHandle<()>>,
}

impl LoopbackGithub {
    /// Start a stand-in that answers each request with the next status and body, then closes.
    pub fn start(answers: Vec<(u16, String)>) -> std::io::Result<LoopbackGithub> {
        LoopbackGithub::start_with_headers(answers.into_iter().map(|(status, body)| (status, Vec::new(), body)).collect())
    }

    /// Start a stand-in whose answers also carry headers.
    pub fn start_with_headers(answers: Vec<ScriptedAnswer>) -> std::io::Result<LoopbackGithub> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?.to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&received);
        let server = std::thread::spawn(move || {
            for (status, headers, body) in answers {
                let Ok((stream, _)) = listener.accept() else { return };
                let Some(request) = read_request(&stream) else { return };
                kept.lock().expect("the record is never poisoned").push(request);
                let mut stream = stream;
                let extra: String = headers.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
                let _ = write!(stream, "HTTP/1.1 {status} Stand-in\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        Ok(LoopbackGithub { address, received, server: Some(server) })
    }

    /// Send a GitHub API request to the stand-in, and read its answer.
    pub fn fetch(&self, request: &Request) -> Result<Response, NetworkError> {
        let path = request.url.strip_prefix(API).ok_or(NetworkError::NotHttps)?;
        let failed = |error: std::io::Error| NetworkError::Failed { code: None, detail: error.to_string() };
        let mut stream = TcpStream::connect(&self.address).map_err(failed)?;
        let body = request.body.clone().unwrap_or_default();
        let mut head = format!("{} {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n", request.method, self.address, body.len());
        for (name, value) in &request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        stream.write_all(format!("{head}\r\n").as_bytes()).and_then(|()| stream.write_all(&body)).map_err(failed)?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).map_err(failed)?;
        let text = String::from_utf8_lossy(&answer);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.split("\r\n");
        let status = lines.next().and_then(|line| line.split(' ').nth(1)).and_then(|code| code.parse().ok()).unwrap_or(0);
        let headers = lines.filter_map(|line| line.split_once(": ")).map(|(name, value)| (name.to_string(), value.to_string())).collect();
        Ok(Response { status, headers, body: body.as_bytes().to_vec() })
    }

    /// Give the requests received until now, in order.
    pub fn received(&self) -> Vec<Received> {
        self.received.lock().expect("the record is never poisoned").clone()
    }
}

impl Drop for LoopbackGithub {
    /// Wake a server still waiting for a request, and let its thread end.
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            if !server.is_finished() {
                drop(TcpStream::connect(&self.address));
            }
            let _ = server.join();
        }
    }
}

/// Read one HTTP request: its line, its headers and the body bytes its length names.
fn read_request(stream: &TcpStream) -> Option<Received> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace();
    let (method, path) = (words.next()?.to_string(), words.next()?.to_string());
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let Some((name, value)) = header.trim_end().split_once(": ") else { break };
        headers.push((name.to_string(), value.to_string()));
    }
    let length = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.parse().ok()).unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("host") && !name.eq_ignore_ascii_case("content-length"));
    Some(Received { method, path, headers, body })
}
