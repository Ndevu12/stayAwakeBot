//! Opens an evidence bundle into a bare repository in a folder this run owns, its hooks off.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::calls::{BUNDLE_UNBUNDLE_IN_A_COPY, INIT_BARE, UPDATE_REFS_IN_A_COPY};
use crate::{Git, GitError, Request};

/// The ref folder a copy keeps each name its bundle holds outside `refs/` in, such as `HEAD`.
pub const OUTSIDE_REFS: &str = "refs/saw-outside/";

/// The most header bytes read to learn a bundle's object format.
const HEADER_BYTES: u64 = 4096;

/// Open a bundle into a bare repository at a place in a folder this run made, or say why it could not be.
pub fn open_bundle(git: &Git, place: &Path, bundle: &Path) -> Result<(), String> {
    let shown = bundle.display();
    let format = object_format(bundle)?;
    let made = git.output(&Request::new(None, INIT_BARE.with_bytes(&[format.as_bytes(), place.as_os_str().as_encoded_bytes()])));
    made.map_err(|error| format!("{shown}: git could not make a repository to open it in: {}", git_said(&error)))?;
    crate::own(place);
    let listed = git
        .output(&Request::new(Some(place), BUNDLE_UNBUNDLE_IN_A_COPY.with_bytes(&[bundle.as_os_str().as_encoded_bytes()])))
        .map_err(|error| format!("{shown}: git refused the bundle: {}", git_said(&error)))?;
    let updates = ref_updates(&String::from_utf8_lossy(&listed)).map_err(|twice| format!("{shown}: the bundle names {twice} twice, at different commits"))?;
    if !updates.is_empty() {
        let mut request = Request::new(Some(place), UPDATE_REFS_IN_A_COPY.call());
        request.stdin = Some(updates.into_bytes());
        git.output(&request).map_err(|error| format!("{shown}: git could not name the bundle's refs: {}", git_said(&error)))?;
    }
    Ok(())
}

/// Give the ref updates naming every commit a bundle listing names, a name outside `refs/` kept under
/// the copy's own folder unless a ref names its commit too, or the name the listing gives two commits.
fn ref_updates(listed: &str) -> Result<String, String> {
    let mut named: BTreeMap<String, &str> = BTreeMap::new();
    let lines: Vec<(&str, &str)> = listed.lines().filter_map(|line| line.split_once(' ')).collect();
    let under_refs: BTreeSet<&str> = lines.iter().filter(|(_, name)| name.starts_with("refs/")).map(|(id, _)| *id).collect();
    for (id, name) in lines {
        if !name.starts_with("refs/") && under_refs.contains(id) {
            continue;
        }
        let kept = if name.starts_with("refs/") { name.to_string() } else { format!("{OUTSIDE_REFS}{name}") };
        if named.insert(kept, id).is_some_and(|earlier| earlier != id) {
            return Err(name.to_string());
        }
    }
    Ok(named.into_iter().map(|(name, id)| format!("create {name} {id}\n")).collect())
}

/// Give what git said when it gave no answer, as one plain line.
pub fn git_said(error: &GitError) -> String {
    match error {
        GitError::Failed(done) => {
            let said = String::from_utf8_lossy(&done.stderr);
            let line = said.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or("nothing");
            format!("git stopped and said: {line}")
        }
        other => other.to_string(),
    }
}

/// Read a bundle's header for the object format it names.
fn object_format(bundle: &Path) -> Result<&'static str, String> {
    let mut header = Vec::new();
    File::open(bundle)
        .and_then(|file| file.take(HEADER_BYTES).read_to_end(&mut header))
        .map_err(|error| format!("{}: the bundle could not be read: {error}", bundle.display()))?;
    let text = String::from_utf8_lossy(&header);
    let Some(version) = ["# v2 git bundle\n", "# v3 git bundle\n"].into_iter().find(|signature| text.starts_with(signature)) else {
        return Err(format!("{}: not a git bundle", bundle.display()));
    };
    let mut capabilities = text[version.len()..].lines().take_while(|line| line.starts_with('@'));
    let sha256 = version.starts_with("# v3") && capabilities.any(|line| line == "@object-format=sha256");
    Ok(if sha256 { "sha256" } else { "sha1" })
}
