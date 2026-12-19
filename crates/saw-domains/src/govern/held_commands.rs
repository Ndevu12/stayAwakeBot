//! The command of an update `saw govern` held where no one could be asked, kept per repository
//! until `saw govern let-in` runs it again in a terminal.

use std::fs;
use std::path::{Path, PathBuf, MAIN_SEPARATOR};

use saw_engine::records::Records;
use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::runs_directly::{decide, Decision};
use saw_git::command_typing::typed_command::take_environment;
use saw_git::command_typing::Environment as Variables;
use saw_git::working_tree_top::top_of_working_tree;
use saw_git::Git;
use saw_platform::env::Environment;
use saw_platform::os_text::{os_string_of_text, os_text};
use saw_platform::sandbox::write::{self, AtALink};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use sha2::{Digest, Sha256};

const VERSION: i64 = 1;
const MOST_BYTES: u64 = 64 << 10;
const KEY_LENGTH: usize = 32;
const TOOLS: [&str; 2] = ["git", "gh"];

/// A command kept for a repository: the repository's top folder, the folder it ran in and the
/// command line with the tool first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCommand {
    pub repository: PathBuf,
    pub ran_in: PathBuf,
    pub command: Vec<String>,
    record: PathBuf,
}

/// Name the folder the held commands are kept in, one file per repository.
pub fn store(environment: &Environment) -> PathBuf {
    environment.xdg_state_home().join("saw").join("govern").join("held")
}

/// Find the top of the working tree a folder is in, resolved, else the folder itself resolved.
pub fn repository_of(git: &Git, folder: &Path) -> PathBuf {
    let top = top_of_working_tree(git, folder).unwrap_or_else(|| folder.to_path_buf());
    fs::canonicalize(&top).unwrap_or(top)
}

/// Read the command kept for the repository a folder is in, none when there is none or it cannot
/// be used.
pub fn read(environment: &Environment, git: &Git, folder: &Path) -> Option<HeldCommand> {
    let store = store(environment);
    let repository = repository_of(git, folder);
    let record = store.join(format!("{}.json", folder_key(&repository)));
    let raw = Records::new(&store, git).read_back(&record, MOST_BYTES, AtALink::Refuse).ok()??;
    let kept = loads(String::from_utf8_lossy(&raw).trim()).ok()?;
    let version = matches!(kept.get("version"), Some(Value::Integer(VERSION)));
    let recorded = kept.get("repository").and_then(|named| named.to_surrogate_text());
    if !version || recorded.is_none_or(|named| !same_text(&named, &os_text(repository.as_os_str()))) {
        return None;
    }
    let words = kept.get("command")?;
    let command: Vec<String> = words.as_list()?.iter().map(|word| word.as_text().map(String::from)).collect::<Option<_>>()?;
    let ran_in = PathBuf::from(os_string_of_text(&kept.get("ran_in")?.to_surrogate_text()?)?);
    command.first().filter(|tool| TOOLS.contains(&tool.as_str()))?;
    Some(HeldCommand { repository, ran_in, command, record })
}

/// Say why a kept command is not run again: it ran outside its repository, or the stand-in runs
/// it without asking saw. None when it may run.
pub fn refusal_to_run(held: &HeldCommand, variables: &Variables) -> Option<&'static str> {
    let ran_in = fs::canonicalize(&held.ran_in).unwrap_or_else(|_| held.ran_in.clone());
    let (ran_in_text, repository) = (os_text(ran_in.as_os_str()).code_points(), os_text(held.repository.as_os_str()).code_points());
    let separator = u32::from(MAIN_SEPARATOR);
    let mut inside = repository.clone();
    while inside.last() == Some(&separator) {
        inside.pop();
    }
    inside.push(separator);
    if ran_in_text != repository && !ran_in_text.starts_with(&inside) {
        return Some("the folder it ran in is outside its repository");
    }
    let (tool, args) = held.command.split_first()?;
    let (left, _taken) = take_environment(variables);
    let decided = decide(tool, args, &ran_in, variables, &Reads::new(&left));
    (decided == Decision::RunsAsTyped).then_some("it is not a command saw checks")
}

/// Remove a kept command.
pub fn drop(held: &HeldCommand) {
    let _ = write::remove_file(&held.record);
}

/// Remove the command kept for the repository a folder is in, when it is still the one given.
pub fn clear(environment: &Environment, git: &Git, folder: &Path, held: &HeldCommand) {
    if read(environment, git, folder).as_ref() == Some(held) {
        drop(held);
    }
}

/// Key a folder the way the editor does: the first 32 hex digits of the SHA-256 of its path, read
/// byte for byte.
pub fn folder_key(folder: &Path) -> String {
    let digest = Sha256::digest(folder.as_os_str().as_encoded_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()[..KEY_LENGTH].to_string()
}

/// Keep the command of an update saw held and offers to let in, replacing the repository's earlier
/// one. Gives the command that lets it in, None when it was not kept.
pub fn keep_for_let_in(environment: &Environment, git: &Git, repo: &Path, command: &[String], ran_in: &Path, at: &str, variables: &Variables) -> Option<Vec<String>> {
    let store = store(environment);
    if saw_git::governed::holding::in_a_repository(git, &store).is_some() {
        return None;
    }
    let repository = repository_of(git, repo);
    let ran_in = fs::canonicalize(ran_in).unwrap_or_else(|_| ran_in.to_path_buf());
    let record = store.join(format!("{}.json", folder_key(&repository)));
    let held = HeldCommand { repository: repository.clone(), ran_in: ran_in.clone(), command: command.to_vec(), record: record.clone() };
    if refusal_to_run(&held, variables).is_some() {
        return None;
    }
    let text = |value: &str| Value::Text(value.to_string());
    let place = |folder: &Path| Value::text(os_text(folder.as_os_str()));
    let body = Value::map(vec![
        (text("version"), Value::Integer(VERSION)),
        (text("repository"), place(&repository)),
        (text("ran_in"), place(&ran_in)),
        (text("command"), Value::list(command.iter().map(|word| text(word)).collect())),
        (text("at"), text(at)),
    ]);
    let written = saw_utils::json::writing::to_string(&body, saw_utils::json::writing::Style::LINE).ok()?;
    let records = Records::new(&store, git);
    records.make_folder(&store).ok()?;
    records.replace(&record, written.as_bytes(), write::Mode::Set(0o600), AtALink::Refuse).ok()?;
    let here = repository_of(git, &std::env::current_dir().ok()?);
    let mut let_in = vec!["saw".to_string(), "govern".into(), "let-in".into()];
    if here != repository {
        let_in.extend(["--repo".to_string(), repository.to_string_lossy().into_owned()]);
    }
    Some(let_in)
}

/// Tell whether two texts hold the same code points, lone surrogates and all.
fn same_text(one: &SurrogateText, other: &SurrogateText) -> bool {
    one.view().points().eq(other.view().points())
}
