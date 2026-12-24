//! Says which repositories of a run hold the config saw's hooks were installed with, which is not in use for them.

use std::io::{self, Write};
use std::path::Path;

use saw_engine::policy::{JudgedRepository, RecordedFiles, left_out_notice};
use saw_git::Git;
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

/// The most characters a path shows.
const PATH_LIMIT: usize = 4096;

/// Write one notice for each repository, of those a run judges, that holds the config.
pub fn say_config_left_out<'r>(recorded: &RecordedFiles, repositories: impl Iterator<Item = JudgedRepository<'r>>, git: &Git, home: &Path, err: &mut dyn Write) -> io::Result<()> {
    let mut said: Vec<JudgedRepository<'_>> = Vec::new();
    for repository in repositories {
        if said.contains(&repository) {
            continue;
        }
        if let Some(file) = recorded.held_by(repository, git) {
            let shown = |path: &Path| plain(&SurrogateText::from(path_text(path).view().replace_text(path_text(home).view(), "~")), PATH_LIMIT);
            let named = match repository {
                JudgedRepository::Around(folder) => shown(folder),
                JudgedRepository::OnGithub(slug) => slug.to_string(),
            };
            writeln!(err, "{}", left_out_notice(&named, &shown(file)))?;
            said.push(repository);
        }
    }
    Ok(())
}
