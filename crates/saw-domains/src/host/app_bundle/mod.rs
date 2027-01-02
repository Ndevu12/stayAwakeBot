//! An installed application's own JavaScript, the modules it loads at startup: no manifest lists
//! it, no lockfile covers it, and removing `node_modules` never reaches it. Grades each module and
//! reports what it could not read.

pub mod archive_links;
pub mod findings;
pub mod marker_scan;
pub mod module_tail;
pub mod packed_archive;
pub mod roots;
pub mod seal;

use std::collections::HashSet;
use std::ffi::OsString;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::{canonical_id, CanonicalId};
use saw_platform::files::{open_regular, walk_tree, Follow};
use saw_utils::characters::lowercase_text;

use crate::host::models::HygieneIssue;
use findings::{modified_module, modified_packed_module, unexamined_note, unreadable_note, unscanned_note};
use marker_scan::{scan_markers, FolderScanner, PACKED_MODULE_UNSCANNED};
use module_tail::{abruptly_padded_line, appended_line, packed_tail, tail_lines, ModuleTail};
use packed_archive::packed_modules;
use roots::{app_bundle_js_roots, packed_archives, BundleBases, JsRoot};

/// How many modules of one tree are read before the rest of it is left.
pub const MAX_FILES_PER_ROOT: usize = 20_000;

const JS_SUFFIXES: [&str; 3] = [".js", ".mjs", ".cjs"];

/// What reading every tree found, gathered for the notes at the end.
#[derive(Default)]
struct Tally {
    issues: Vec<HygieneIssue>,
    unbounded: usize,
    truncated: usize,
    unreadable: Vec<PathBuf>,
    never_entered: Vec<PathBuf>,
    unscanned: Vec<String>,
}

impl Tally {
    /// Add what kept a module from being cleared, each reason once.
    fn note_unscanned(&mut self, reason: &str) {
        if !self.unscanned.iter().any(|named| named == reason) {
            self.unscanned.push(reason.to_string());
        }
    }
}

/// Grade the JavaScript installed applications load at startup. A module that looks modified is
/// `info`. With a scanner, its folder is content-scanned, and confirmed markers make it an active
/// foothold. Takes the folders applications are installed under and the scanner, none when
/// `--verify` was not asked. Returns each modified module's finding, then the notes on what was
/// not checked in full, not read, or not cleared.
pub fn check_app_bundles(bases: &BundleBases, scanner: Option<FolderScanner<'_>>) -> Vec<HygieneIssue> {
    let mut tally = Tally::default();
    let roots = app_bundle_js_roots(bases, &mut tally.unreadable);
    let mut walked = HashSet::new();
    for root in roots {
        read_tree(&root, scanner, &mut walked, &mut tally);
    }
    for archive in packed_archives(bases, &mut tally.unreadable) {
        read_archive(&archive, scanner, &mut tally);
    }
    let notes = [
        unexamined_note(tally.unbounded, tally.truncated, &tally.never_entered),
        unreadable_note(&tally.unreadable),
        unscanned_note(&tally.unscanned),
    ];
    tally.issues.into_iter().chain(notes.into_iter().flatten()).collect()
}

/// Read every module of one tree, each folder once across all trees. Takes the tree, the scanner,
/// the folders already read and the tally to add to.
fn read_tree(root: &JsRoot, scanner: Option<FolderScanner<'_>>, walked: &mut HashSet<CanonicalId>, tally: &mut Tally) {
    let mut examined = 0;
    let mut blocked: Vec<PathBuf> = Vec::new();
    walk_tree(
        &root.path,
        &mut |folder, folders, others| {
            if !walked.insert(canonical_id(folder)) {
                folders.clear();
                return ControlFlow::Continue(());
            }
            if root.max_depth.is_some_and(|most| depth(&root.path, folder) >= most) {
                folders.clear();
            }
            read_modules(folder, others, root.is_npm_client, scanner, &mut examined, tally);
            if examined >= MAX_FILES_PER_ROOT {
                tally.truncated = tally.truncated.max(1);
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        },
        &mut |folder, _| blocked.push(folder.to_path_buf()),
    );
    if root.is_a_bundle || examined > 0 {
        tally.unreadable.extend(blocked);
    } else {
        tally.never_entered.extend(blocked);
    }
}

/// Read the modules in one folder, in name order, up to the tree's limit. Takes the folder, the
/// names of what is in it besides folders, whether it is npm's own client, the scanner, the count
/// read in this tree until now and the tally to add to.
fn read_modules(folder: &Path, mut names: Vec<OsString>, is_npm_client: bool, scanner: Option<FolderScanner<'_>>, examined: &mut usize, tally: &mut Tally) {
    names.sort();
    for name in names {
        let lowered = lowercase_text(&name.to_string_lossy());
        if !JS_SUFFIXES.iter().any(|suffix| lowered.ends_with(suffix)) {
            continue;
        }
        if *examined >= MAX_FILES_PER_ROOT {
            tally.truncated += 1;
            break;
        }
        *examined += 1;
        let module = folder.join(&name);
        let lines = match tail_lines(&module) {
            ModuleTail::Unreadable => {
                tally.unreadable.push(module);
                continue;
            }
            ModuleTail::TooFarBack => {
                tally.unbounded += 1;
                continue;
            }
            ModuleTail::Read(lines) => lines,
        };
        if lines.is_empty() || appended_line(&lines).is_none() {
            continue;
        }
        let scan = scanner.map(|scanner| scan_markers(scanner, folder)).unwrap_or_default();
        if let Some(reason) = &scan.stopped_by {
            tally.note_unscanned(reason);
        }
        tally.issues.push(modified_module(&module, &scan, is_npm_client));
    }
}

/// Read every module packed in one archive into the tally, each the way a module on disk is read.
fn read_archive(archive: &Path, scanner: Option<FolderScanner<'_>>, tally: &mut Tally) {
    let Some((mut file, length, listing)) = open_regular(archive, Follow::Links, None).ok().and_then(|(mut file, length)| {
        let listing = packed_modules(&mut file)?;
        Some((file, length, listing))
    }) else {
        tally.unreadable.push(archive.to_path_buf());
        return;
    };
    if listing.cut_short {
        tally.truncated += 1;
    }
    tally.unreadable.extend(listing.unresolved_links.iter().map(|inner| archive.join(inner)));
    for module in listing.modules {
        let shown = archive.join(&module.inner);
        if module.start.checked_add(module.size).is_none_or(|end| end > length) {
            tally.unreadable.push(shown);
            continue;
        }
        match packed_tail(&mut file, module.start, module.size) {
            ModuleTail::Unreadable => tally.unreadable.push(shown),
            ModuleTail::TooFarBack => tally.unbounded += 1,
            ModuleTail::Read(lines) if abruptly_padded_line(&lines).is_some() => {
                if scanner.is_some() {
                    tally.note_unscanned(PACKED_MODULE_UNSCANNED);
                }
                tally.issues.push(modified_packed_module(&shown));
            }
            ModuleTail::Read(_) => {}
        }
    }
}

/// Count how many folders below a tree a folder is. Takes the tree and the folder. Returns the
/// count, zero for a folder not under it.
fn depth(root: &Path, folder: &Path) -> usize {
    folder.strip_prefix(root).map_or(0, |below| below.components().count())
}
