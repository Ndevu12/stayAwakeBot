//! Names the infected files that links of a checkout led to and that stay on the disk when the links are gone.

use std::fs;
use std::path::{Path, PathBuf};

use saw_model::finding::{Confidence, Finding};
use saw_platform::files::{path_of_text, with_its_folder_there};
use saw_platform::files::presence::is_link;
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::linked_folders::LinkedFolders;
use crate::remediation::oracle::{ContentJudge, could_not_judge};

/// The links of a checkout that lead to a file with a payload, each with the file.
#[derive(Debug, Clone, Default)]
pub struct InfectedBehindLinks(Vec<(SurrogateText, PathBuf)>);

impl InfectedBehindLinks {
    /// Find the links among the paths of the confirmed findings.
    pub fn among(root: &Path, findings: &[Finding], judge: &dyn ContentJudge) -> InfectedBehindLinks {
        let mut found: Vec<(SurrogateText, PathBuf)> = Vec::new();
        for finding in findings.iter().filter(|finding| finding.confidence == Confidence::Confirmed) {
            if !found.iter().any(|(link, _)| *link == finding.path) {
                found.extend(infected_file_behind(root, &finding.path, judge).map(|file| (finding.path.clone(), file)));
            }
        }
        InfectedBehindLinks(found)
    }

    /// Add the files of the checkout that stored links open and the checkout has no link to any more.
    pub fn and_stored(mut self, root: &Path, no_longer_opened: &LinkedFolders, judge: &dyn ContentJudge) -> InfectedBehindLinks {
        for (file, link) in no_longer_opened.each() {
            let place = path_of_text(file).map(|below| real_path(&root.join(below))).filter(|place| place.is_file());
            let said = place.as_ref().and_then(|place| judge.confirms_behind_a_link(&fs::read(place).ok()?, &link.with_surrogates_replaced(), file));
            if said.is_some_and(|said| !said.is_empty() && !could_not_judge(Some(&said))) {
                self.0.extend(place.map(|place| (link.clone(), place)));
            }
        }
        self
    }

    /// Give the links that no longer lead to their file, with the file still on the disk.
    pub fn left(&self, root: &Path) -> Vec<(SurrogateText, PathBuf)> {
        let leads_there = |link: &SurrogateText, file: &PathBuf| path_of_text(link).is_some_and(|link| real_path(&root.join(link)) == *file);
        self.0.iter().filter(|(link, file)| !leads_there(link, file) && file.is_file()).cloned().collect()
    }
}

/// Give the file a link leads to when it carries a payload under the link's name.
fn infected_file_behind(root: &Path, link: &SurrogateText, judge: &dyn ContentJudge) -> Option<PathBuf> {
    let place = root.join(path_of_text(link)?);
    let place = with_its_folder_there(&place);
    let file = Some(real_path(&place)).filter(|file| is_link(&place) && file.is_file())?;
    let said = judge.confirms(&fs::read(&file).ok()?, &link.with_surrogates_replaced(), false)?;
    (!said.is_empty() && !could_not_judge(Some(&said))).then_some(file)
}
