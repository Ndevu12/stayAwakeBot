use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

/// What saw's worker answered: the verdict, the document and the release that answered.
pub struct Answer {
    pub verdict: String,
    pub document: Option<Value>,
    pub release: Option<String>,
}

impl Answer {
    fn missing() -> Self {
        Self { verdict: "not verified".into(), document: None, release: None }
    }
}

fn release_in(part: Option<&Value>) -> Option<String> {
    part?.get("release")?.as_str().filter(|release| !release.is_empty()).map(str::to_string)
}

/// saw's worker process, started on the first question and started again once when it fails.
pub struct Worker {
    program: PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
    dir: Option<PathBuf>,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    next_id: u64,
}

impl Worker {
    /// Build saw's worker, run by `python -P`. Takes the Python program. Returns the worker, not yet
    /// started.
    pub fn python(python: PathBuf) -> Self {
        Self::launching(python, vec!["-P".into(), "-m".into(), "stayawake.bots.mcp.worker".into()])
    }

    /// Build a worker that runs a program with arguments. Takes both. Returns the worker, not yet
    /// started.
    pub fn launching(program: PathBuf, args: Vec<String>) -> Self {
        Self { program, args, env: Vec::new(), dir: None, child: None, stdin: None, stdout: None, next_id: 1 }
    }

    /// Set an environment variable the worker starts with. Takes its name and value. Returns the
    /// worker.
    pub fn with_env(mut self, name: &str, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// Set the folder the worker starts in. Takes the folder. Returns the worker.
    pub fn in_dir(mut self, dir: &Path) -> Self {
        self.dir = Some(dir.to_path_buf());
        self
    }

    /// End the worker process, when one is running.
    pub fn stop(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn start(&mut self) -> bool {
        self.stop();
        let mut command = Command::new(&self.program);
        command.args(&self.args);
        for (name, value) in &self.env {
            command.env(name, value);
        }
        if let Some(dir) = &self.dir {
            command.current_dir(dir);
        }
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        let Ok(mut child) = command.spawn() else {
            return false;
        };
        self.stdin = child.stdin.take();
        self.stdout = child.stdout.take().map(BufReader::new);
        let ready = self.stdin.is_some() && self.stdout.is_some();
        self.child = Some(child);
        ready
    }

    fn round(&mut self, method: &str, extra: &Value) -> Option<Answer> {
        let id = self.next_id;
        self.next_id += 1;
        let mut request = serde_json::Map::new();
        request.insert("jsonrpc".into(), json!("2.0"));
        request.insert("id".into(), json!(id));
        request.insert("method".into(), json!(method));
        request.insert("params".into(), extra.clone());
        let mut line = serde_json::to_vec(&request).ok()?;
        line.push(b'\n');
        self.stdin.as_mut()?.write_all(&line).ok()?;
        self.stdin.as_mut()?.flush().ok()?;
        let mut buf = String::new();
        if self.stdout.as_mut()?.read_line(&mut buf).ok()? == 0 {
            return None;
        }
        let value: Value = serde_json::from_str(&buf).ok()?;
        if value.get("id") != Some(&json!(id)) {
            return None;
        }
        if let Some(error) = value.get("error") {
            let verdict = error.get("message").and_then(Value::as_str).unwrap_or("not verified");
            if verdict.is_empty() {
                return None;
            }
            return Some(Answer { verdict: verdict.to_string(), document: None, release: release_in(error.get("data")) });
        }
        let result = value.get("result")?;
        let verdict = result.get("verdict")?.as_str()?.to_string();
        if verdict.is_empty() {
            return None;
        }
        let document = match result.get("document") {
            Some(doc) if doc.is_object() => Some(doc.clone()),
            Some(_) => return None,
            None => None,
        };
        Some(Answer { verdict, document, release: release_in(Some(result)) })
    }

    /// Ask the worker one question. Takes the method and its parameters. Returns the answer, "not
    /// verified" when none came.
    pub fn ask(&mut self, method: &str, extra: Value) -> Answer {
        if self.child.is_none() && !self.start() {
            return Answer::missing();
        }
        if let Some(answer) = self.round(method, &extra) {
            return answer;
        }
        if !self.start() {
            return Answer::missing();
        }
        self.round(method, &extra).unwrap_or_else(Answer::missing)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}
