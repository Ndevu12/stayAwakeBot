use std::path::PathBuf;
use std::process::Stdio;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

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

pub struct Worker {
    program: PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
    dir: Option<PathBuf>,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<tokio::process::ChildStdout>>,
    next_id: u64,
}

impl Worker {
    /// The worker, run by `python` with `-P` so the folder the editor opened, which is the working
    /// directory, cannot supply the modules Python loads.
    pub fn python(python: PathBuf) -> Self {
        Self::launching(python, vec!["-P".into(), "-m".into(), "stayawake.bots.mcp.worker".into()])
    }

    pub(crate) fn launching(program: PathBuf, args: Vec<String>) -> Self {
        Self { program, args, env: Vec::new(), dir: None, child: None, stdin: None, stdout: None, next_id: 1 }
    }

    #[cfg(test)]
    pub(crate) fn with_env(mut self, name: &str, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    #[cfg(test)]
    pub(crate) fn in_dir(mut self, dir: &std::path::Path) -> Self {
        self.dir = Some(dir.to_path_buf());
        self
    }

    async fn stop(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
        }
    }

    async fn start(&mut self) -> bool {
        self.stop().await;
        let mut command = Command::new(&self.program);
        command.args(&self.args);
        for (name, value) in &self.env {
            command.env(name, value);
        }
        if let Some(dir) = &self.dir {
            command.current_dir(dir);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let Ok(mut child) = command.spawn() else {
            return false;
        };
        self.stdin = child.stdin.take();
        self.stdout = child.stdout.take().map(BufReader::new);
        let ready = self.stdin.is_some() && self.stdout.is_some();
        self.child = Some(child);
        ready
    }

    async fn round(&mut self, method: &str, extra: &Value) -> Option<Answer> {
        let id = self.next_id;
        self.next_id += 1;
        let mut request = serde_json::Map::new();
        request.insert("jsonrpc".into(), json!("2.0"));
        request.insert("id".into(), json!(id));
        request.insert("method".into(), json!(method));
        request.insert("params".into(), extra.clone());
        let mut line = serde_json::to_vec(&request).ok()?;
        line.push(b'\n');
        self.stdin.as_mut()?.write_all(&line).await.ok()?;
        self.stdin.as_mut()?.flush().await.ok()?;
        let mut buf = String::new();
        if self.stdout.as_mut()?.read_line(&mut buf).await.ok()? == 0 {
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

    pub async fn ask(&mut self, method: &str, extra: Value) -> Answer {
        if self.child.is_none() && !self.start().await {
            return Answer::missing();
        }
        if let Some(answer) = self.round(method, &extra).await {
            return answer;
        }
        if !self.start().await {
            return Answer::missing();
        }
        self.round(method, &extra).await.unwrap_or_else(Answer::missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn python() -> Option<PathBuf> {
        ["python3", "python"].into_iter().map(PathBuf::from).find(|candidate| {
            std::process::Command::new(candidate).arg("-c").arg("import sys").output().is_ok()
        })
    }

    /// Modules a folder could plant that Python loads while it starts `-m`, before the worker's own.
    const PLANTED: [&str; 3] = ["runpy", "types", "sysconfig"];

    /// Ask a worker started in a folder holding look-alikes of Python's own modules, and return the
    /// look-alikes that were imported.
    async fn imported_from_the_folder(worker: impl FnOnce(PathBuf) -> Worker, name: &str) -> String {
        let program = python().expect("python");
        let root = std::env::temp_dir().join(format!("saw-worker-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let folder = root.join("opened");
        std::fs::create_dir_all(&folder).unwrap();
        let marker = root.join("imported");
        for module in PLANTED {
            std::fs::write(
                folder.join(format!("{module}.py")),
                format!("open({:?}, 'a').write({module:?} + ' ')\n", marker.to_string_lossy()),
            )
            .unwrap();
        }
        let mut started = worker(program).in_dir(&folder);
        let _ = started.ask("scan", json!({"path": folder.to_string_lossy()})).await;
        started.stop().await;
        let imported = std::fs::read_to_string(&marker).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&root);
        imported
    }

    #[tokio::test]
    async fn the_worker_imports_nothing_from_the_folder_it_runs_in() {
        assert_eq!(imported_from_the_folder(Worker::python, "safe").await, "");
    }

    #[tokio::test]
    async fn without_safe_path_the_folder_would_supply_modules() {
        let unprotected = |python| Worker::launching(python, vec!["-m".into(), "stayawake.bots.mcp.worker".into()]);
        assert_ne!(imported_from_the_folder(unprotected, "unprotected").await, "");
    }

    #[tokio::test]
    async fn a_failed_worker_is_started_once_more() {
        let program = python().expect("python");
        let dir = std::env::temp_dir().join(format!("saw-worker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let count = dir.join("count");
        let _ = std::fs::remove_file(&count);
        let script = dir.join("reply.py");
        std::fs::write(&script, concat!(
            "import json, os, sys\n",
            "path = os.environ['SAW_TEST_COUNT']\n",
            "n = int(open(path).read()) if os.path.exists(path) else 0\n",
            "n += 1\n",
            "open(path, 'w').write(str(n))\n",
            "if n == 1:\n",
            "    raise SystemExit(1)\n",
            "req = json.loads(sys.stdin.readline())\n",
            "sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': {'verdict': 'clean', 'document': {'schema_version': 1}, 'release': '9.9.9'}}) + '\\n')\n",
            "sys.stdout.flush()\n",
        )).unwrap();
        let mut worker = Worker::launching(program, vec![script.to_string_lossy().into_owned()])
            .with_env("SAW_TEST_COUNT", count.to_string_lossy());
        let answer = worker.ask("scan", json!({"path": "/any"})).await;
        assert_eq!(answer.verdict, "clean");
        assert_eq!(answer.document.unwrap()["schema_version"], 1);
        assert_eq!(answer.release.as_deref(), Some("9.9.9"));
        worker.stop().await;
    }
}
