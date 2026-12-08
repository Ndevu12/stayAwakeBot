use std::path::PathBuf;

use saw_mcp::worker::Worker;
use serde_json::json;

fn python() -> Option<PathBuf> {
    ["python3", "python"].into_iter().map(PathBuf::from).find(|candidate| {
        std::process::Command::new(candidate).arg("-c").arg("import sys").output().is_ok()
    })
}

fn imported_from_the_folder(worker: impl FnOnce(PathBuf) -> Worker, name: &str) -> String {
    let program = python().expect("python");
    let root = std::env::temp_dir().join(format!("saw-worker-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let folder = root.join("opened");
    std::fs::create_dir_all(&folder).unwrap();
    let marker = root.join("imported");
    let planted = folder.join("stayawake");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(
        planted.join("__init__.py"),
        format!("open({:?}, 'a').write('stayawake ')\n", marker.to_string_lossy()),
    )
    .unwrap();
    let mut started = worker(program).in_dir(&folder);
    let _ = started.ask("scan", json!({"path": folder.to_string_lossy()}));
    started.stop();
    let imported = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    imported
}

#[test]
fn the_worker_imports_nothing_from_the_folder_it_runs_in() {
    assert_eq!(imported_from_the_folder(Worker::python, "safe"), "");
}

#[test]
fn without_safe_path_the_folder_would_supply_modules() {
    let unprotected = |python| Worker::launching(python, vec!["-m".into(), "stayawake.bots.mcp.worker".into()]);
    assert_ne!(imported_from_the_folder(unprotected, "unprotected"), "");
}

#[test]
fn a_failed_worker_is_started_once_more() {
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
    let answer = worker.ask("scan", json!({"path": "/any"}));
    assert_eq!(answer.verdict, "clean");
    assert_eq!(answer.document.unwrap()["schema_version"], 1);
    assert_eq!(answer.release.as_deref(), Some("9.9.9"));
    worker.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
