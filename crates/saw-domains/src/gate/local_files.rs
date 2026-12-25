//! Reads a checkout's workflows, and the `action.yml` of a local action one of them uses, from its
//! working tree.

use std::fs;
use std::io;
use std::path::Path;

use saw_model::gate::UnreadFile;
use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::program_text::decoded_text;

use super::constants::WORKFLOW_DIR;
use super::workflows::Workflows;

/// The file names a local action's definition goes by, in the order they are tried.
pub const ACTION_FILES: [&str; 2] = ["action.yml", "action.yaml"];

/// Tell whether a file name ends in a YAML extension after a name of its own.
fn is_yaml_name(name: &SurrogateText) -> bool {
    let name = name.view();
    [".yml", ".yaml"].iter().any(|extension| name.point_count() > extension.len() && name.ends_with(extension))
}

/// Read a file's text, each bad byte sequence written as U+FFFD and every line ending a newline,
/// none where there is no file.
fn file_text(path: &Path) -> io::Result<Option<String>> {
    let is_absent = |error: &io::Error| matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory);
    match fs::metadata(path) {
        Ok(found) if !found.is_file() => Ok(None),
        Err(error) if is_absent(&error) => Ok(None),
        Err(error) => Err(error),
        Ok(_) => fs::read(path).map(|bytes| Some(decoded_text(&bytes))),
    }
}

/// Name a file of a checkout that could not be read, and why.
fn unread_file(path: SurrogateText, error: &io::Error) -> UnreadFile {
    UnreadFile { path, why: error.to_string() }
}

/// Read each workflow file of a checkout by its path, a name that is not UTF-8 kept byte for byte.
pub fn local_workflows(repo: &Path) -> Workflows {
    let mut workflows = Workflows::default();
    let entries = match fs::read_dir(repo.join(WORKFLOW_DIR)) {
        Ok(entries) => entries,
        Err(error) => {
            if !matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) {
                workflows.unread.push(unread_file(SurrogateText::from(WORKFLOW_DIR), &error));
            }
            return workflows;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                workflows.unread.push(unread_file(SurrogateText::from(WORKFLOW_DIR), &error));
                break;
            }
        };
        let name = os_text(&entry.file_name());
        if !is_yaml_name(&name) {
            continue;
        }
        let mut path = SurrogateTextBuilder::default();
        path.push_str(&format!("{WORKFLOW_DIR}/"));
        path.push_view(name.view());
        match file_text(&entry.path()) {
            Ok(Some(text)) => {
                workflows.texts.insert(path.finish(), text);
            }
            Ok(None) => {}
            Err(error) => workflows.unread.push(unread_file(path.finish(), &error)),
        }
    }
    workflows.unread.sort_by(|left, right| left.path.cmp(&right.path));
    workflows
}

/// Read the definition of the local action a `uses: ./path` names in a checkout, none when it has
/// none, or the file that could not be read.
pub fn local_action(repo: &Path, uses: &str) -> Result<Option<String>, UnreadFile> {
    let folder = uses[2..].trim_matches('/');
    for name in ACTION_FILES {
        match file_text(&repo.join(folder).join(name)) {
            Ok(Some(text)) => return Ok(Some(text)),
            Ok(None) => {}
            Err(error) => return Err(unread_file(SurrogateText::from(format!("{folder}/{name}")), &error)),
        }
    }
    Ok(None)
}
