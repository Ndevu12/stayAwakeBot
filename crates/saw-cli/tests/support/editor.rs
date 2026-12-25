//! An editor that answers the stand-in's questions: a sandbox with scripts for git and saw, a
//! questions folder only its owner may write to, and a thread that answers one question.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use saw_platform::sandbox::Isolated;
use serde_json::{json, Value};

use super::{linked_asking_a_saw_program_as, run_in, sandbox_variables, script, variable, work_folder, Output};

pub const COMMIT: &str = "c0ffee0123456789c0ffee0123456789c0ffee01";
const FAKE_SAW: &str = "#!/bin/sh\n\
    if [ \"$1\" = scan ]; then echo scanned >> \"$SCAN_LOG\"; exit 0; fi\n\
    if [ \"$2\" = prepare ]; then cat \"$PREPARE_ANSWER\"; exit \"$PREPARE_EXIT\"; fi\n\
    if [ \"$2\" = apply ]; then for a in \"$@\"; do printf '[%s]' \"$a\"; done >> \"$APPLY_LOG\";\n\
    if [ -f \"$APPLY_ANSWER\" ]; then cat \"$APPLY_ANSWER\"; exit \"$(cat \"$APPLY_EXIT\")\"; fi; echo '{\"applied\":true}'; exit 0; fi\n\
    exit 1\n";
const FAKE_GIT: &str = "#!/bin/sh\nfor word in \"$@\"; do if [ \"$word\" = pull ]; then echo \"$@\" >> \"$REAL_LOG\"; break; fi; done\n";

pub type Responder = Box<dyn FnOnce(&Path, &Value) + Send>;

/// A sandboxed folder with scripts for git and saw, and the editor's questions folder.
pub struct Editor {
    pub sandbox: Isolated,
    pub dir: PathBuf,
    pub questions: PathBuf,
}

impl Editor {
    /// Make the folder, its scripts and a questions folder only its owner may write to, in a sandbox.
    pub fn new(sandbox: Isolated) -> Editor {
        let dir = work_folder(&sandbox);
        script(&dir.join("fake-saw"), FAKE_SAW);
        script(&dir.join("real-git"), FAKE_GIT);
        let questions = dir.join("questions");
        fs::create_dir(&questions).unwrap();
        fs::set_permissions(&questions, fs::Permissions::from_mode(0o700)).unwrap();
        Editor { sandbox, dir, questions }
    }

    /// Have saw hold the update for review, as suspicious or as infected.
    pub fn held(&self, infected: bool) {
        let mut decision = json!({
            "choices": ["let-in", "leave-unchanged"],
            "let_in": ["saw", "govern", "apply", "--repo", ".", "--into", "/held", "--accept", COMMIT],
            "confirm": if infected { "typed" } else { "yes" },
            "let_in_later": ["saw", "govern", "let-in"],
        });
        if infected {
            decision["type_to_confirm"] = json!("app");
        }
        let finding = json!({"signature_id": "S1", "severity": "high", "path": ".claude/settings.json",
                             "description": "runs a program", "evidence": "x", "confidence": "heuristic"});
        let verdict = if infected { "infected" } else { "suspicious" };
        self.prepares(&json!({"scan": {"any_error": false, "results": [{"verdict": verdict, "findings": [finding]}]},
                              "next_steps": ["Check .claude/settings.json"], "decision": decision}), 1);
    }

    /// Have saw say it cannot check the update and leave the choice to the user.
    pub fn cannot_check(&self) {
        self.prepares(&json!({"reason": "the repository has no remote to fetch from",
                              "decision": {"choices": ["run-as-typed", "leave-unchanged"], "scan_after": ["saw", "scan", self.dir]}}), 2);
    }

    /// Set what saw's prepare answers and its exit code.
    pub fn prepares(&self, answer: &Value, exit: i32) {
        fs::write(self.dir.join("prepare.json"), answer.to_string()).unwrap();
        fs::write(self.dir.join("prepare.exit"), exit.to_string()).unwrap();
    }

    /// Set what saw's apply answers and its exit code.
    pub fn applies(&self, answer: &str, exit: i32) {
        fs::write(self.dir.join("apply.json"), answer).unwrap();
        fs::write(self.dir.join("apply.exit"), exit.to_string()).unwrap();
    }

    /// Run `git pull` with no terminal and a questions folder named, the responder answering in
    /// that folder or the editor's own. Gives what the stand-in did and the question asked.
    pub fn pull(&self, questions: &Path, extra: &[(&str, &str)], respond: Responder) -> (Output, Option<Value>) {
        let finished = Arc::new(AtomicBool::new(false));
        let watched = if questions.is_absolute() && questions.is_dir() { questions.to_path_buf() } else { self.questions.clone() };
        let editor = {
            let (folder, finished) = (watched, finished.clone());
            thread::spawn(move || answer_one_question(&folder, &finished, respond))
        };
        let exit = fs::read_to_string(self.dir.join("prepare.exit")).unwrap_or_else(|_| "0".into());
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([
            variable("SAW_REAL_GIT", self.dir.join("real-git")),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_SYSTEM", "1"),
            variable("PATH", std::env::join_paths([self.dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap()),
            variable("PREPARE_ANSWER", self.dir.join("prepare.json")),
            variable("PREPARE_EXIT", exit.trim()),
            variable("APPLY_LOG", self.dir.join("apply.log")),
            variable("APPLY_ANSWER", self.dir.join("apply.json")),
            variable("APPLY_EXIT", self.dir.join("apply.exit")),
            variable("SCAN_LOG", self.dir.join("scan.log")),
            variable("REAL_LOG", self.dir.join("real.log")),
            variable("SAW_GOVERN_QUESTIONS", questions),
            variable("SAW_GOVERN_QUESTIONS_WAIT", "20"),
        ]);
        let named: Vec<(OsString, OsString)> = extra.iter().map(|(name, value)| variable(name, *value)).collect();
        variables.retain(|(name, _)| !named.iter().any(|(given, _)| given == name));
        variables.extend(named);
        let output = run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), &["pull"], &self.dir, &variables);
        finished.store(true, Ordering::SeqCst);
        (output, editor.join().unwrap())
    }

    pub fn applied(&self) -> String {
        fs::read_to_string(self.dir.join("apply.log")).unwrap_or_default()
    }

    pub fn real_ran(&self) -> bool {
        self.real_runs().contains("pull")
    }

    /// Give each command line the real git ran a pull with, one to a line.
    pub fn real_runs(&self) -> String {
        fs::read_to_string(self.dir.join("real.log")).unwrap_or_default()
    }

    pub fn scanned(&self) -> bool {
        fs::read_to_string(self.dir.join("scan.log")).is_ok_and(|log| log.contains("scanned"))
    }

    pub fn questions_left(&self) -> Vec<String> {
        fs::read_dir(&self.questions).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect()
    }
}

/// Wait for one question in the folder and hand it to the responder, until the stand-in finishes.
fn answer_one_question(folder: &Path, finished: &AtomicBool, respond: Responder) -> Option<Value> {
    while !finished.load(Ordering::SeqCst) {
        let asked = fs::read_dir(folder).ok()?.filter_map(Result::ok).find(|entry| entry.file_name().to_string_lossy().ends_with(".question.json"));
        if let Some(entry) = asked {
            let question: Value = serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap();
            respond(folder, &question);
            return Some(question);
        }
        thread::sleep(Duration::from_millis(10));
    }
    None
}

/// Write an answer whole under the question's answer name.
pub fn write_answer(folder: &Path, id: &str, answer: &Value) {
    let being_written = folder.join(format!(".{id}.writing"));
    fs::write(&being_written, answer.to_string()).unwrap();
    fs::rename(&being_written, folder.join(format!("{id}.answer.json"))).unwrap();
}

/// Answer the question with a document, its id filled in when the document names none.
pub fn answering(answer: Value) -> Responder {
    Box::new(move |folder, question| {
        let id = question["id"].as_str().unwrap().to_string();
        let mut answer = answer;
        if answer.get("id").is_none() {
            answer["id"] = json!(id);
        }
        write_answer(folder, &id, &answer);
    })
}

pub fn never_answering() -> Responder {
    Box::new(|_, _| {})
}
