//! Finds the files the last commit or the index opens by a tool's name through links, whatever the checkout holds now.

use std::collections::BTreeSet;
use std::path::Path;

use saw_detect::tool_names::READ_BY_TOOLS;
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::links_followed::{Followed, LedTo, WayTaken};
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::working_tree::listed_entries::{Entries, has_head, head_entries, index_entries, is_repository};
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use super::linked_folders::{LinkedFolders, folder_and_name, is_name, is_opened_in, stored_with};

/// A tool's name with one way the index lets it take.
pub type NamedWay = (SurrogateText, WayTaken);

/// Find each file the last commit gives a tool's name through links, None when git could not answer.
pub fn opened_in_the_last_commit(git: &Git, repo: &Path) -> Option<LinkedFolders> {
    if has_head(git, repo) == Some(false) {
        return Some(LinkedFolders::default());
    }
    let asked: Vec<(String, SurrogateText)> = names_through_links(&head_entries(git, repo)?).into_iter().map(|name| ("HEAD".to_string(), name)).collect();
    let in_each_view = GitRepo::new(repo, git, None).with_and_without_missing_folders(|objects| objects.led_to_where_held(&asked))?;
    Some(files_led_to(in_each_view.into_iter().flat_map(|led_to| asked.iter().map(|(_, name)| name.clone()).zip(led_to))))
}

/// Follow each tool's name through the links of the index, whichever versions of a conflict are kept. None when git could not answer.
pub fn ways_in_the_index(git: &Git, repo: &Path) -> Option<Vec<NamedWay>> {
    if is_repository(git, repo) == Some(false) {
        return Some(Vec::new());
    }
    let staged = index_entries(git, repo)?;
    let names: Vec<SurrogateText> = names_through_links(&staged).into_iter().collect();
    let in_each_view = GitRepo::new(repo, git, None).with_and_without_missing_folders(|objects| objects.led_to_in_a_listing(&staged, &names))?;
    let ways = in_each_view.into_iter().flat_map(|ways| names.iter().zip(ways));
    Some(ways.flat_map(|(name, ways)| ways.into_iter().map(|way| (name.clone(), way))).collect())
}

/// Give each file with the names the ways lead to it from.
pub fn files_opened(ways: &[NamedWay]) -> LinkedFolders {
    files_led_to(ways.iter().map(|(name, way)| (name.clone(), way.led_to.clone())))
}

/// Pair each file with the name that led to it, a name that is the file itself left out.
fn files_led_to(names: impl Iterator<Item = (SurrogateText, Followed)>) -> LinkedFolders {
    let files = names.filter_map(|(name, led_to)| match led_to {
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
        if is_name(name, READ_BY_TOOLS.is_one) {
            let file_names = file_names.get_or_insert_with(|| stored.keys().map(|path| folder_and_name(path).1.to_text()).collect());
            names.extend(file_names.iter().filter(|name| is_opened_in(link, name.view())).map(|name| joined([link.view(), name.view()], "/")));
        } else if is_opened_in(&folder.to_text(), name) || is_name(name, READ_BY_TOOLS.reads_anywhere) {
            names.insert(link.clone());
        }
    }
    names
}
