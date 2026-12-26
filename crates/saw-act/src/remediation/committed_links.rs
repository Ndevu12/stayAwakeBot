//! Finds the files the last commit opens by a tool's name through links, whatever the checkout holds now.

use std::collections::BTreeSet;
use std::path::Path;

use saw_detect::tool_names::READ_BY_TOOLS;
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::links_followed::LedTo;
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::working_tree::listed_entries::{Entries, has_head, head_entries};
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use super::linked_folders::{LinkedFolders, folder_and_name, is_opened_in, stored_with};

/// Find each file the last commit gives a tool's name through links, None when git could not answer.
pub fn opened_in_the_last_commit(git: &Git, repo: &Path) -> Option<LinkedFolders> {
    if has_head(git, repo) == Some(false) {
        return Some(LinkedFolders::default());
    }
    let asked: Vec<(String, SurrogateText)> = names_through_links(&head_entries(git, repo)?).into_iter().map(|name| ("HEAD".to_string(), name)).collect();
    let led_to = GitRepo::new(repo, git, None).led_to_where_held(&asked)?;
    let files = asked.into_iter().zip(led_to).filter_map(|((_, name), led_to)| match led_to {
        Ok(LedTo::File(file, _)) if file != name => Some((file, name)),
        _ => None,
    });
    Some(files.collect())
}

/// List each tool's name a stored link has, or can give a file of the folder it leads to.
fn names_through_links(stored: &Entries) -> BTreeSet<SurrogateText> {
    let mut names = BTreeSet::new();
    let mut file_names: Option<BTreeSet<SurrogateText>> = None;
    for link in stored_with(stored, SYMLINK_MODE) {
        let (folder, name) = folder_and_name(link);
        if name.as_str().is_some_and(READ_BY_TOOLS.is_one) {
            let file_names = file_names.get_or_insert_with(|| stored.keys().map(|path| folder_and_name(path).1.to_text()).collect());
            names.extend(file_names.iter().filter(|name| is_opened_in(link, name.view())).map(|name| joined([link.view(), name.view()], "/")));
        } else if is_opened_in(&folder.to_text(), name) || name.as_str().is_some_and(READ_BY_TOOLS.reads_anywhere) {
            names.insert(link.clone());
        }
    }
    names
}
