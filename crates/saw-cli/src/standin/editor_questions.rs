//! The questions the stand-in leaves for an editor when no person is at a terminal: what each asks,
//! the document the editor reads, and which answers count.

use std::env;
use std::fs;

use saw_utils::data_value::Value;

/// The answer that runs a command as typed.
pub const RUN_AS_TYPED: &str = "run-as-typed";
/// The answer that lets in an update saw held.
pub const LET_IN: &str = "let-in";
/// The answer that leaves the folder unchanged.
pub const LEAVE_UNCHANGED: &str = "leave-unchanged";

const SCHEMA_VERSION: i64 = 1;

/// What a question asks.
#[derive(Debug, Clone)]
pub enum Asked {
    /// Whether to run a command saw could not check, or checked and could not bring in.
    CannotCheck { reason: String, checked: bool },
    /// Whether to let in an update saw held: the commit to accept, whether the infected update's
    /// confirmation is needed, its findings and the next steps.
    Held { accept: String, confirm: bool, findings: Vec<Value>, next_steps: Vec<String> },
}

/// One question: what it asks, the command line with the tool first, and the folder it ran in.
#[derive(Debug, Clone)]
pub struct Question {
    pub asked: Asked,
    pub argv: Vec<String>,
    pub folder: String,
}

impl Question {
    /// Ask about a command run in the current folder.
    pub fn about(tool: &str, args: &[String], asked: Asked) -> Question {
        let folder = env::current_dir().map(|here| fs::canonicalize(&here).unwrap_or(here)).unwrap_or_default();
        let argv = std::iter::once(tool.to_string()).chain(args.iter().cloned()).collect();
        Question { asked, argv, folder: folder.to_string_lossy().into_owned() }
    }

    /// List the answers this question takes.
    pub fn choices(&self) -> [&'static str; 2] {
        match self.asked {
            Asked::CannotCheck { .. } => [RUN_AS_TYPED, LEAVE_UNCHANGED],
            Asked::Held { .. } => [LET_IN, LEAVE_UNCHANGED],
        }
    }

    /// Write the question the editor reads, under its id.
    pub fn document(&self, id: &str) -> Value {
        let mut fields = vec![
            entry("schema_version", Value::Integer(SCHEMA_VERSION)),
            entry("id", text(id)),
            entry("choices", Value::list(self.choices().iter().map(|choice| text(choice)).collect())),
            entry("argv", Value::list(self.argv.iter().map(|word| text(word)).collect())),
            entry("folder", text(&self.folder)),
        ];
        match &self.asked {
            Asked::CannotCheck { reason, checked } => {
                fields.extend([entry("kind", text("cannot-check")), entry("reason", text(reason)), entry("checked", Value::Bool(*checked))]);
            }
            Asked::Held { accept, confirm, findings, next_steps } => fields.extend([
                entry("kind", text("held")),
                entry("findings", Value::list(findings.clone())),
                entry("next_steps", Value::list(next_steps.iter().map(|step| text(step)).collect())),
                entry("accept", text(accept)),
                entry("confirm", Value::Bool(*confirm)),
            ]),
        }
        Value::map(fields)
    }

    /// Give the answer chosen, or why an answer does not count for this question.
    pub fn counted(&self, answer: &Value, id: &str) -> Result<&'static str, &'static str> {
        if text_at(answer, "id").as_deref() != Some(id) {
            return Err("its id is not this question's");
        }
        let given = text_at(answer, "answer").unwrap_or_default();
        let Some(chosen) = self.choices().into_iter().find(|choice| *choice == given) else {
            return Err("its answer is not one of this question's choices");
        };
        if let (Asked::Held { accept, confirm, .. }, LET_IN) = (&self.asked, chosen) {
            if text_at(answer, "accept").as_deref() != Some(accept.as_str()) {
                return Err("it does not accept the commit saw checked");
            }
            if *confirm && !matches!(answer.get("confirm"), Some(Value::Bool(true))) {
                return Err("an infected update is let in only with confirm set to true");
            }
        }
        Ok(chosen)
    }
}

fn entry(key: &str, value: Value) -> (Value, Value) {
    (text(key), value)
}

fn text(written: &str) -> Value {
    Value::Text(written.to_string())
}

fn text_at(document: &Value, key: &str) -> Option<String> {
    document.get(key).as_ref().and_then(Value::as_text).map(String::from)
}
