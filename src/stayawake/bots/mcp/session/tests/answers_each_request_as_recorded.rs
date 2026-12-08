use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const RECORDED: &str = include_str!("recorded_replies.txt");

const WORKER: &str = concat!(
    "import json, sys\n",
    "while True:\n",
    "    line = sys.stdin.readline()\n",
    "    if not line:\n",
    "        break\n",
    "    req = json.loads(line)\n",
    "    if req['params'].get('path') == '/unread':\n",
    "        reply = {'error': {'code': -32000, 'message': 'not verified', 'data': {'release': '9.9.9'}}}\n",
    "    else:\n",
    "        reply = {'result': {'verdict': 'clean', 'document': {'schema_version': 1, 'method': req['method'], 'params': req['params']}, 'release': '9.9.9'}}\n",
    "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req['id'], **reply}) + '\\n')\n",
    "    sys.stdout.flush()\n",
);

fn exchanges() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut exchanges: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in RECORDED.lines() {
        if let Some(request) = line.strip_prefix("> ") {
            exchanges.push((request, Vec::new()));
        } else if let Some(reply) = line.strip_prefix("< ") {
            exchanges.last_mut().expect("a reply follows a request").1.push(reply);
        }
    }
    exchanges
}

#[test]
fn every_request_is_answered_as_recorded() {
    let root = std::env::temp_dir().join(format!("saw-mcp-recorded-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let module = root.join("stayawake/bots/mcp");
    fs::create_dir_all(&module).unwrap();
    for package in ["stayawake", "stayawake/bots", "stayawake/bots/mcp"] {
        fs::write(root.join(package).join("__init__.py"), "").unwrap();
    }
    fs::write(module.join("worker.py"), WORKER).unwrap();

    let mut server = Command::new(env!("CARGO_BIN_EXE_saw-mcp"))
        .arg("--python").arg("python3")
        .env("PYTHONPATH", &root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("saw-mcp starts");
    let mut input = server.stdin.take().unwrap();
    let output = BufReader::new(server.stdout.take().unwrap());
    let (sent, replies) = mpsc::channel();
    thread::spawn(move || {
        for line in output.lines() {
            if sent.send(line.unwrap_or_default()).is_err() {
                break;
            }
        }
    });

    for (request, expected) in exchanges() {
        input.write_all(format!("{request}\n").as_bytes()).unwrap();
        input.flush().unwrap();
        for reply in expected {
            let answered = replies.recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|_| panic!("no reply to {request}"));
            assert_eq!(answered, reply, "the reply to {request}");
        }
    }
    drop(input);
    assert!(server.wait().unwrap().success());
    assert!(replies.recv_timeout(Duration::from_secs(5)).is_err(), "a reply nothing asked for");
    let _ = fs::remove_dir_all(&root);
}
