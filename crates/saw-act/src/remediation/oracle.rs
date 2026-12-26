//! Whether content still confirms a payload: asked of a path in a stored tree, or of a file on disk,
//! through a judge that scans content as one file.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::Path;

use saw_detect::signatures::Signatures;
use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_model::finding::Finding;
use saw_platform::files::with_its_folder_there;
use saw_platform::os_text::os_string_of_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The content went unjudged: it could not be read, written out or scanned.
pub const READ_ERROR: &str = "read-error";
pub const MATERIALIZE_ERROR: &str = "materialize-error";
pub const SCAN_ERROR: &str = "scan-error";
/// What a file on disk is now: still carrying, changed, unreadable, refused or absent.
pub const CARRIES: &str = "carries";
pub const CHANGED: &str = "changed";
pub const UNREADABLE: &str = "unreadable";
pub const REFUSED: &str = "refused";
pub const ABSENT: &str = "absent";
const MATCHERS_BEYOND_ONE_FILE: [&str; 3] = ["git-history", "dependency-audit", "installed-package-audit"];

/// Scans content as one file at a path and names the confirmed signature it triggers.
pub trait ContentJudge {
    /// The confirmed signature id the content triggers, an error token when it went unjudged, or None.
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String>;

    /// The answer for a file under the name a link gives it, without what the operator's allowlist accepts at its own path.
    fn confirms_behind_a_link(&self, content: &[u8], name: &str, _file: &SurrogateText) -> Option<String> {
        self.confirms(content, name, false)
    }

    /// Tell whether the operator's allowlist accepts a finding under a link's name at the file the link leads to.
    fn is_accepted_at_its_file(&self, _finding: &Finding, _file: &SurrogateText) -> bool {
        false
    }
}

/// Tell whether an answer means the content went unjudged.
pub fn could_not_judge(verdict: Option<&str>) -> bool {
    matches!(verdict, Some(READ_ERROR | MATERIALIZE_ERROR | SCAN_ERROR))
}

/// The signatures of the matchers that judge a single file's own content.
pub fn payload_matchers(signatures: &Signatures) -> Signatures {
    signatures.only(|matcher| !MATCHERS_BEYOND_ONE_FILE.contains(&matcher))
}

/// Answers whether a path's content in a stored tree confirms a payload, each blob judged once.
pub struct Survives<'a> {
    repo: &'a GitRepo<'a>,
    judge: &'a dyn ContentJudge,
    judged: RefCell<HashMap<(SurrogateText, String), Option<String>>>,
}

impl<'a> Survives<'a> {
    /// Ask about the repository's trees through the judge.
    pub fn new(repo: &'a GitRepo<'a>, judge: &'a dyn ContentJudge) -> Survives<'a> {
        Survives { repo, judge, judged: RefCell::new(HashMap::new()) }
    }

    /// The signature or error token the path's content in a tree confirms, None when it is clean or absent.
    pub fn check(&self, treeish: &str, path: &SurrogateText) -> Option<String> {
        let Some(entry) = self.repo.entry_at(treeish, path) else { return Some(READ_ERROR.into()) };
        let entry = entry?;
        let key = (path.clone(), entry.oid.clone());
        if let Some(known) = self.judged.borrow().get(&key) {
            return known.clone();
        }
        let verdict = match self.repo.blob_bytes(&entry.oid) {
            None => Some(READ_ERROR.into()),
            Some(blob) => self.judge.confirms(&blob, &path.with_surrogates_replaced(), entry.mode == "120000"),
        };
        self.judged.borrow_mut().insert(key, verdict.clone());
        verdict
    }
}

/// What the file at a path under `root` is now: CARRIES, CHANGED, ABSENT or UNREADABLE.
pub fn still_condemned(root: &Path, path: &SurrogateText, judge: &dyn ContentJudge) -> &'static str {
    let Some(named) = os_string_of_text(path) else { return UNREADABLE };
    let target = root.join(named);
    let target = with_its_folder_there(&target);
    let path = &path.with_surrogates_replaced();
    let verdict = match std::fs::symlink_metadata(&target) {
        Ok(found) if found.file_type().is_symlink() => match std::fs::read_link(&target) {
            Ok(link) => judge.confirms(link.as_os_str().as_encoded_bytes(), path, true),
            Err(_) => return UNREADABLE,
        },
        Ok(found) if found.is_dir() => return UNREADABLE,
        _ => match std::fs::read(&target) {
            Ok(content) => judge.confirms(&content, path, false),
            Err(error) if error.kind() == ErrorKind::NotFound => return ABSENT,
            Err(_) => return UNREADABLE,
        },
    };
    if could_not_judge(verdict.as_deref()) {
        return UNREADABLE;
    }
    if verdict.is_some() { CARRIES } else { CHANGED }
}
