//! Finds the files the last commit or the index opens by a tool's name through links, whatever the checkout holds now.

use std::collections::BTreeSet;
use std::path::Path;

use saw_detect::tool_names::READ_BY_TOOLS;
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::links_followed::{Followed, LedTo};
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::working_tree::listed_entries::{Entries, has_head, head_entries, index_entries, is_repository};
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use super::linked_folders::{LinkedFolders, folder_and_name, is_opened_in, stored_with};

/// Find each file the last commit gives a tool's name through links, None when git could not answer.
pub fn opened_in_the_last_commit(git: &Git, repo: &Path) -> Option<LinkedFolders> {
    if has_head(git, repo) == Some(false) {
        return Some(LinkedFolders::default());
    }
    let asked: Vec<(String, SurrogateText)> = names_through_links(&head_entries(git, repo)?).into_iter().map(|name| ("HEAD".to_string(), name)).collect();
    let led_to = GitRepo::new(repo, git, None).led_to_where_held(&asked)?;
    Some(files_led_to(asked.into_iter().map(|(_, name)| name), led_to))
}

/// Find each file the index gives a tool's name through links, None when git could not answer.
pub fn opened_in_the_index(git: &Git, repo: &Path) -> Option<LinkedFolders> {
    if is_repository(git, repo) == Some(false) {
        return Some(LinkedFolders::default());
    }
    let staged = index_entries(git, repo)?;
    let mut opened = LinkedFolders::default();
    for version in versions_of(&staged) {
        let names: Vec<SurrogateText> = names_through_links(&version).into_iter().collect();
        let led_to = GitRepo::new(repo, git, None).led_to_in_a_listing(&version, &names)?;
        opened = opened.and(&files_led_to(names.into_iter(), led_to));
    }
    Some(opened)
}

/// Give the index once for each version its conflicts hold, a path with fewer versions by its last one.
fn versions_of(staged: &Entries) -> impl Iterator<Item = Entries> {
    let most = staged.values().map(Vec::len).max().unwrap_or(0);
    (0..most).map(move |at| staged.iter().filter_map(|(path, held)| Some((path.clone(), vec![held.get(at).or(held.last())?.clone()]))).collect())
}

/// Pair each file with the name that led to it, a name that is the file itself left out.
fn files_led_to(names: impl Iterator<Item = SurrogateText>, led_to: Vec<Followed>) -> LinkedFolders {
    let files = names.zip(led_to).filter_map(|(name, led_to)| match led_to {
        Ok(LedTo::File(file, _)) if file != name => Some((file, name)),
        _ => None,
    });
    files.collect()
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
