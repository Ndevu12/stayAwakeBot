//! Finds the files the last commit stores that a tool opens through a link of the checkout's own, one git does not store.

use std::fs;
use std::path::Path;

use saw_detect::tool_names::files_tools_read;
use saw_git::Git;
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::working_tree::listed_entries::{Entries, head_entries, index_entries};
use saw_platform::files::{path_of_text, path_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::link_text::path_a_link_names;
use super::linked_folders::LinkedFolders;

/// What the mode of every regular file starts with.
const REGULAR_FILE: &str = "100";

/// Give each file the last commit stores that a tool opens at the checkout's root through a link git does not store, with that name.
pub fn opened_by_links_git_does_not_store(git: &Git, repo: &Path) -> LinkedFolders {
    let Some(head) = head_entries(git, repo) else { return LinkedFolders::default() };
    let index = index_entries(git, repo).unwrap_or_default();
    let has_mode = |entries: &Entries, path: &SurrogateText, mode: &str| entries.get(path).is_some_and(|listed| listed.iter().any(|(kept, _)| kept.starts_with(mode)));
    let is_a_link_git_does_not_store = |name: &SurrogateText| !has_mode(&index, name, SYMLINK_MODE) && !has_mode(&head, name, SYMLINK_MODE);
    let target_of = |name: &SurrogateText| -> Option<SurrogateText> {
        let place = repo.join(path_of_text(name)?);
        let text = path_text(&fs::read_link(&place).ok()?).with_surrogates_replaced();
        path_a_link_names(name, &if cfg!(windows) { text.replace('\\', "/") } else { text })
    };
    let mut opened: Vec<(SurrogateText, SurrogateText)> = Vec::new();
    for (folder, names) in files_tools_read() {
        let folder_name = SurrogateText::from(*folder);
        let folder_target = is_a_link_git_does_not_store(&folder_name).then(|| target_of(&folder_name)).flatten();
        for name in names {
            let opened_as = SurrogateText::from(format!("{folder}/{name}"));
            let file = match &folder_target {
                Some(target) => Some(SurrogateText::from(format!("{}/{name}", target.with_surrogates_replaced()))),
                None => is_a_link_git_does_not_store(&opened_as).then(|| target_of(&opened_as)).flatten(),
            };
            opened.extend(file.filter(|file| has_mode(&head, file, REGULAR_FILE)).map(|file| (file, opened_as)));
        }
    }
    opened.into_iter().collect()
}
