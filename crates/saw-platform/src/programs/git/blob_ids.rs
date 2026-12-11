//! Names the blob git would store for a piece of content.

use std::path::Path;

use crate::programs::Finished;
use crate::programs::git::{Context, Git, Pass, Request};

/// Name the blob git would store for each piece of content, in the repository's own object format,
/// feeding each to git and writing none to disk. Takes the git handle, the pass the scan runs in
/// (None for none), the repository's folder and the contents. Returns their object ids in order, or
/// None for a question git could not answer.
pub fn blob_ids(git: &Git, pass: Option<&Pass>, repo: &Path, contents: &[&[u8]]) -> Option<Vec<String>> {
    contents.iter().map(|content| blob_id(git, pass, repo, content)).collect()
}

fn blob_id(git: &Git, pass: Option<&Pass>, repo: &Path, content: &[u8]) -> Option<String> {
    let mut request = Request::new(Context::Untrusted, Some(repo), &["hash-object", "--no-filters", "--stdin"]);
    request.stdin = Some(content.to_vec());
    let finished = match pass {
        Some(pass) => git.run_in(pass, &request),
        None => git.run(&request),
    };
    let named = finished.ok().filter(Finished::succeeded)?.stdout;
    let id = String::from_utf8(named).ok()?.trim_end_matches('\n').to_string();
    (!id.is_empty() && id.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(id)
}
