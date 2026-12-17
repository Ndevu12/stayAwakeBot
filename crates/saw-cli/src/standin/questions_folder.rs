//! The folder an editor names in `SAW_GOVERN_QUESTIONS`: saw writes `<id>.question.json` there,
//! waits a bounded time for `<id>.answer.json`, and removes both afterwards.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use saw_git::folder_guard::{belongs_to_this_user, lies_inside_a_repository};
use saw_platform::random::fill_random;
use saw_platform::sandbox::write::{remove_file, write_new, AtALink, Mode};
use saw_present::standin_messages::editor_questions::{
    answer_does_not_count, asked_the_editor, could_not_ask_the_editor, no_answer_in_time, not_using_the_questions_folder, wait_is_not_seconds,
};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps_with_sorted_keys;

use super::editor_questions::Question;

const FOLDER_VARIABLE: &str = "SAW_GOVERN_QUESTIONS";
const WAIT_VARIABLE: &str = "SAW_GOVERN_QUESTIONS_WAIT";
const DEFAULT_WAIT_SECONDS: u64 = 120;
const LONGEST_WAIT_SECONDS: u64 = 600;
const LONGEST_ANSWER_BYTES: u64 = 64 << 10;
const LOOK_AGAIN_AFTER: Duration = Duration::from_millis(100);
const ID_BYTES: usize = 16;

/// The questions folder an editor named, and how long saw waits for an answer there.
#[derive(Debug)]
pub struct QuestionsFolder {
    folder: PathBuf,
    wait: Duration,
}

impl QuestionsFolder {
    /// Read the questions folder an editor named, and how long to wait, saying on stderr why a
    /// folder named there is not used.
    pub fn named() -> Option<Self> {
        let folder = PathBuf::from(env::var_os(FOLDER_VARIABLE).filter(|value| !value.is_empty())?);
        if let Err(why) = usable(&folder) {
            eprintln!("{}", not_using_the_questions_folder(&folder.display().to_string(), why));
            return None;
        }
        Some(QuestionsFolder { folder, wait: wait_from_environment() })
    }

    /// Ask the editor a question and wait for the answer chosen, none for an answer that does not
    /// count or none in time.
    pub fn ask(&self, question: &Question) -> Option<&'static str> {
        let id = new_id().map_err(|error| eprintln!("{}", could_not_ask_the_editor(&error))).ok()?;
        let asking = Asking::new(&self.folder, &id);
        if let Err(error) = asking.write(&question.document(&id)) {
            eprintln!("{}", could_not_ask_the_editor(&error));
            return None;
        }
        eprintln!("{}", asked_the_editor(self.wait.as_secs()));
        let deadline = Instant::now() + self.wait;
        loop {
            match asking.read_answer() {
                Some(Ok(answer)) => {
                    return question.counted(&answer, &id).map_err(|why| eprintln!("{}", answer_does_not_count(why))).ok();
                }
                Some(Err(why)) => {
                    eprintln!("{}", answer_does_not_count(why));
                    return None;
                }
                None if Instant::now() >= deadline => {
                    eprintln!("{}", no_answer_in_time());
                    return None;
                }
                None => thread::sleep(LOOK_AGAIN_AFTER),
            }
        }
    }
}

/// Say why a folder cannot hold questions: it must be a full path to a folder, not a link, this
/// user owns, only its owner may write to, outside every git repository.
fn usable(folder: &Path) -> Result<(), &'static str> {
    if !folder.is_absolute() {
        return Err("it is not an absolute path");
    }
    let found = fs::symlink_metadata(folder).map_err(|_| "it does not exist")?;
    if found.file_type().is_symlink() {
        return Err("it is a link");
    }
    if !found.is_dir() {
        return Err("it is not a folder");
    }
    if !belongs_to_this_user(folder, &found) {
        return Err("it belongs to another user");
    }
    if others_may_write(&found) {
        return Err("other users may write to it");
    }
    if lies_inside_a_repository(folder) {
        return Err("it lies inside a git repository");
    }
    Ok(())
}

/// Tell whether a file's mode lets its group or other users write to it.
#[cfg(unix)]
fn others_may_write(found: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    found.mode() & 0o022 != 0
}

/// Tell whether other users may write to a file: never by its mode on this system.
#[cfg(not(unix))]
fn others_may_write(_found: &fs::Metadata) -> bool {
    false
}

/// Read how long to wait for an answer: the seconds `SAW_GOVERN_QUESTIONS_WAIT` names, at most ten
/// minutes, else two minutes.
fn wait_from_environment() -> Duration {
    let seconds = match env::var(WAIT_VARIABLE) {
        Ok(written) => written.trim().parse::<u64>().unwrap_or_else(|_| {
            eprintln!("{}", wait_is_not_seconds(WAIT_VARIABLE, DEFAULT_WAIT_SECONDS));
            DEFAULT_WAIT_SECONDS
        }),
        Err(_) => DEFAULT_WAIT_SECONDS,
    };
    Duration::from_secs(seconds.min(LONGEST_WAIT_SECONDS))
}

/// Make a question's id: 128 random bits, in hex.
fn new_id() -> Result<String, String> {
    let mut bytes = [0u8; ID_BYTES];
    fill_random(&mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// One question's files in the questions folder, removed when it is dropped.
struct Asking {
    question: PathBuf,
    answer: PathBuf,
}

impl Asking {
    fn new(folder: &Path, id: &str) -> Self {
        Asking { question: folder.join(format!("{id}.question.json")), answer: folder.join(format!("{id}.answer.json")) }
    }

    /// Write the question whole under its own name, never over an entry already there.
    fn write(&self, document: &Value) -> Result<(), String> {
        let written = dumps_with_sorted_keys(document).ok_or("the question could not be written as JSON")?;
        write_new(&self.question, format!("{written}\n").as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).map_err(|error| error.to_string())
    }

    /// Read the answer: none until a JSON object is there, else the answer, or why the file there
    /// cannot be one: a link, not a regular file, another user's file or one past the limit.
    fn read_answer(&self) -> Option<Result<Value, &'static str>> {
        let found = fs::symlink_metadata(&self.answer).ok()?;
        if found.file_type().is_symlink() {
            return Some(Err("it is a link"));
        }
        if !found.is_file() {
            return Some(Err("it is not a regular file"));
        }
        if !belongs_to_this_user(&self.answer, &found) {
            return Some(Err("it belongs to another user"));
        }
        let mut written = String::new();
        fs::File::open(&self.answer).ok()?.take(LONGEST_ANSWER_BYTES + 1).read_to_string(&mut written).ok()?;
        if written.len() as u64 > LONGEST_ANSWER_BYTES {
            return Some(Err("it is too long"));
        }
        loads(&written).ok().filter(|answer| matches!(answer, Value::Map(_))).map(Ok)
    }
}

impl Drop for Asking {
    fn drop(&mut self) {
        for file in [&self.question, &self.answer] {
            let _ = remove_file(file);
        }
    }
}
