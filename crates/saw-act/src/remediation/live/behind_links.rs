//! Names the infected files that links of a checkout led to and that stay on the disk when the links are gone.

use std::fs;
use std::path::{Path, PathBuf};

use saw_model::finding::{Confidence, Finding};
use saw_platform::files::path_of_text;
use saw_platform::files::presence::is_link;
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::index_state::lexists;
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

    /// Give the links that are gone while their file is still on the disk.
    pub fn left(self, root: &Path) -> Vec<(SurrogateText, PathBuf)> {
        self.0.into_iter().filter(|(link, file)| !lexists(root, link) && file.is_file()).collect()
    }
}

/// Give the file a link leads to when it carries a payload under the link's name.
fn infected_file_behind(root: &Path, link: &SurrogateText, judge: &dyn ContentJudge) -> Option<PathBuf> {
    let place = root.join(path_of_text(link)?);
    let file = Some(real_path(&place)).filter(|file| is_link(&place) && file.is_file())?;
    let said = judge.confirms(&fs::read(&file).ok()?, &link.with_surrogates_replaced(), false)?;
    (!said.is_empty() && !could_not_judge(Some(&said))).then_some(file)
}
