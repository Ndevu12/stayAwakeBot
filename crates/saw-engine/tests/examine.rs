//! Tests for examining a local target: a file one matcher cannot read is set aside and the matcher
//! runs again, and a matcher that cannot go on leaves the others running.

mod support {
    pub mod folder_readings;
}

use std::fs;
use std::path::PathBuf;

use saw_detect::matchers::{FileError, FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of};
use saw_detect::signatures::Signature;
use saw_engine::examiner::examine::examine;
use saw_engine::examiner::local::LocalTarget;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_platform::sandbox::Isolated;
use saw_utils::json::reading::loads;
use support::folder_readings::{folder, options};

struct Recording {
    name: &'static str,
    unreadable: Option<&'static str>,
    cannot_go_on: bool,
}

impl Matcher for Recording {
    fn handles(&self) -> &'static str {
        self.name
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        target.record_unread(format!("{} started", self.name));
        if self.cannot_go_on {
            return Err(MatcherError::Unscannable("cannot go on".into()));
        }
        let mut found = Vec::new();
        for file in target.files() {
            if Some(file.shown()) == self.unreadable {
                let error = loads("{").unwrap_err();
                return Err(MatcherError::Unreadable { path: file, error: FileError::Json(error) });
            }
            found.push(MatchedFinding { finding: finding_of(&signatures[0], &file), matched_text: None });
        }
        Ok(found)
    }
}

#[test]
fn a_file_a_matcher_cannot_read_is_set_aside_and_a_matcher_that_cannot_go_on_leaves_the_rest() {
    let isolated = Isolated::new("examine").unwrap();
    let tree = isolated.folder("tree").unwrap();
    for name in ["a.js", "b.json", "c.js"] {
        fs::write(tree.join(name), "x").unwrap();
    }
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let matchers = MatcherSet::new(vec![
        Box::new(Recording { name: "content", unreadable: Some("b.json"), cannot_go_on: false }),
        Box::new(Recording { name: "filename", unreadable: None, cannot_go_on: true }),
    ]);
    let target = LocalTarget::new(folder(&tree, 1000), &options(1000), PathBuf::from("/nonexistent-home"), None);
    let evidence = examine(&target, &matchers, policy.signatures());
    let read = |name: &str| -> Vec<String> { evidence.by_matcher[name].iter().map(|finding| finding.path.with_surrogates_replaced()).collect() };
    let mut content = read("content");
    content.sort();
    assert_eq!(content, ["a.js", "c.js"]);
    assert!(read("filename").is_empty());
    assert_eq!(evidence.read_errors.iter().filter(|error| *error == "content started").count(), 1);
    assert!(evidence.read_errors.iter().any(|error| error.starts_with("content: b.json: ")));
    assert!(evidence.read_errors.contains(&"filename: cannot go on".to_string()));
    assert!(target.is_set_aside(&FilePath::of_text("b.json")));
}
