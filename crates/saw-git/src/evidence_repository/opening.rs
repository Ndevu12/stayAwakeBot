//! Opens an evidence bundle into a bare repository in a folder this run owns, its hooks off.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::calls::{BUNDLE_UNBUNDLE_IN_A_COPY, INIT_BARE, UPDATE_REFS_IN_A_COPY};
use crate::{Git, Request};

/// The most header bytes read to learn a bundle's object format.
const HEADER_BYTES: u64 = 4096;

/// Open a bundle into a bare repository at a place in a folder this run made, or say why it could not be.
pub fn open_bundle(git: &Git, place: &Path, bundle: &Path) -> Result<(), String> {
    let shown = bundle.display();
    let format = object_format(bundle)?;
    let made = git.output(&Request::new(None, INIT_BARE.with_bytes(&[format.as_bytes(), place.as_os_str().as_encoded_bytes()])));
    made.map_err(|error| format!("{shown}: git could not make a repository to open it in: {error:?}"))?;
    crate::own(place);
    let listed = git
        .output(&Request::new(Some(place), BUNDLE_UNBUNDLE_IN_A_COPY.with_bytes(&[bundle.as_os_str().as_encoded_bytes()])))
        .map_err(|error| format!("{shown}: git refused the bundle: {error:?}"))?;
    let updates = ref_updates(&String::from_utf8_lossy(&listed));
    if !updates.is_empty() {
        let mut request = Request::new(Some(place), UPDATE_REFS_IN_A_COPY.call());
        request.stdin = Some(updates.into_bytes());
        git.output(&request).map_err(|error| format!("{shown}: git could not name the bundle's refs: {error:?}"))?;
    }
    Ok(())
}

/// Give the ref updates that name each ref a bundle listing holds, once each.
fn ref_updates(listed: &str) -> String {
    let named: BTreeMap<&str, &str> = listed.lines().filter_map(|line| line.split_once(' ')).filter(|(_, name)| name.starts_with("refs/")).map(|(id, name)| (name, id)).collect();
    named.into_iter().map(|(name, id)| format!("create {name} {id}\n")).collect()
}

/// Read a bundle's header for the object format it names.
fn object_format(bundle: &Path) -> Result<&'static str, String> {
    let mut header = Vec::new();
    File::open(bundle)
        .and_then(|file| file.take(HEADER_BYTES).read_to_end(&mut header))
        .map_err(|error| format!("{}: the bundle could not be read: {error}", bundle.display()))?;
    let text = String::from_utf8_lossy(&header);
    if !text.starts_with("# v2 git bundle\n") && !text.starts_with("# v3 git bundle\n") {
        return Err(format!("{}: not a git bundle", bundle.display()));
    }
    Ok(if text.lines().any(|line| line == "@object-format=sha256") { "sha256" } else { "sha1" })
}
