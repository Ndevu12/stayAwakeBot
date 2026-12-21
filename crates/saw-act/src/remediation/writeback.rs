//! Writes a recovered or stripped file's text over the working copy, the original kept first, and
//! puts the original back when the written file does not read back clean.

use std::fs;
use std::path::Path;

use saw_platform::sandbox::paths::is_safe_write_target;
use saw_utils::program_text::decoded_text;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::changes::{ChangeError, backup, under};
use super::loader_fingerprints::{LoaderFingerprints, carries_payload};
use super::recovery_proof::{file_extension, safe_to_recover};
use super::remedies::{Recovery, Suggested};
use super::seam::{is_subsequence, seam_strip};

const RESTORE_MODE: &str = "restore";

#[cfg(unix)]
fn has_other_names(target: &Path) -> bool {
    fs::metadata(target).map_or(true, |found| std::os::unix::fs::MetadataExt::nlink(&found) > 1)
}

#[cfg(not(unix))]
fn has_other_names(target: &Path) -> bool {
    fs::metadata(target).is_err()
}

/// Write new text after keeping the original, putting it back when the write does not verify.
fn backup_write_verify(root: &Path, relative: &SurrogateText, new_text: &str, rollback: &Path, fingerprints: &LoaderFingerprints) -> Result<bool, ChangeError> {
    let target = under(root, relative)?;
    if has_other_names(&target) {
        return Ok(false);
    }
    let named = target.strip_prefix(root).unwrap_or(&target);
    backup(root, named, Some(rollback))?;
    fs::write(&target, new_text)?;
    let restored = decoded_text(&fs::read(&target)?);
    if restored != new_text || carries_payload(&restored, fingerprints)? {
        let kept = rollback.join(named);
        if kept.exists() {
            super::changes::copy_file(&kept, &target)?;
        }
        return Ok(false);
    }
    Ok(true)
}

/// The live text of a file the expected text may be written over, None when it may not.
fn writable_text(root: &Path, relative: &SurrogateText, expected: &str, fingerprints: &LoaderFingerprints) -> Result<Option<String>, ChangeError> {
    let target = under(root, relative)?;
    if expected.is_empty() || !is_safe_write_target(&target, root) || !target.exists() || carries_payload(expected, fingerprints)? {
        return Ok(None);
    }
    Ok(Some(decoded_text(&fs::read(&target)?)))
}

/// Write a seam excision when the live file still excises to the expected text.
fn apply_seam_excision(root: &Path, relative: &SurrogateText, expected: &str, rollback: &Path, fingerprints: &LoaderFingerprints) -> Result<bool, ChangeError> {
    let Some(current) = writable_text(root, relative, expected, fingerprints)? else { return Ok(false) };
    if seam_strip(&current, &file_extension(&relative.with_surrogates_replaced()), fingerprints)?.as_deref() != Some(expected) {
        return Ok(false);
    }
    backup_write_verify(root, relative, expected, rollback, fingerprints)
}

/// Write a whole-file restore when the expected text is a safe reduction of the live file.
fn apply_whole_file_restore(root: &Path, relative: &SurrogateText, expected: &str, rollback: &Path, fingerprints: &LoaderFingerprints) -> Result<bool, ChangeError> {
    let Some(current) = writable_text(root, relative, expected, fingerprints)? else { return Ok(false) };
    if !safe_to_recover(&current, expected, fingerprints)? || !is_subsequence(expected, &current) {
        return Ok(false);
    }
    backup_write_verify(root, relative, expected, rollback, fingerprints)
}

/// Write a recovery's clean text over the working copy, true when it was written and verified.
pub fn apply_recovery(root: &Path, recovery: &Recovery, rollback: &Path, fingerprints: &LoaderFingerprints) -> Result<bool, ChangeError> {
    if recovery.excised {
        return apply_seam_excision(root, &recovery.path, &recovery.clean_text, rollback, fingerprints);
    }
    apply_whole_file_restore(root, &recovery.path, &recovery.clean_text, rollback, fingerprints)
}

/// Write a suggested strip or restore over the working copy, true when it was written and verified.
pub fn apply_suggested(root: &Path, suggested: &Suggested, rollback: &Path, fingerprints: &LoaderFingerprints) -> Result<bool, ChangeError> {
    if suggested.apply_mode == RESTORE_MODE {
        return apply_whole_file_restore(root, &suggested.path, &suggested.excised_text, rollback, fingerprints);
    }
    apply_seam_excision(root, &suggested.path, &suggested.excised_text, rollback, fingerprints)
}
