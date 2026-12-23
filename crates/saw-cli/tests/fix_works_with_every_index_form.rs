//! Tests that a fix commits and cleans whatever form the repository keeps its index in, and leaves an index git reads.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::loader_sample::{CLEAN_CONFIG, payload, suspected};
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const PAYLOAD: &str = "postcss.config.mjs";
const RESTORED: &str = "lib/postcss.config.mjs";
const STAGED: &str = "lib/fonts/README.md";
const UNTRACKED: &str = "lib/early.txt";
const EDITED: &str = "lib/work.txt";
const SPLIT: &[&str] = &["config", "core.splitIndex", "true"];
const SPARSE: &[&str] = &["sparse-checkout", "set", "--cone", "--sparse-index", "lib"];

/// The note the malware leaves beside its fonts, joined at run time from pieces no scan names.
fn dropped_beside_the_fonts() -> String {
    ["# Fonts Directory\nThis directory contains custom fonts for the ", "Block", "chain Explorer application.\nRequired: ", "Block", "chainFont-Regular, TechMono-Regular.\n"].concat()
}

#[test]
fn a_fix_is_committed_and_what_was_staged_is_cleaned_and_kept() {
    for (at, forms) in [vec![SPLIT], vec![SPARSE], vec![SPLIT, SPARSE], vec![SPARSE, SPLIT]].iter().enumerate() {
        let home = Home::new(Isolated::new(&format!("fix-index-form-{at}")).unwrap());
        let repo = home.repository("project");
        for (path, content) in [(PAYLOAD, CLEAN_CONFIG), (RESTORED, CLEAN_CONFIG), (STAGED, "fonts\n"), (UNTRACKED, "e\n"), (EDITED, "before\n"), ("docs/a/x.txt", "x\n"), ("other/b/y.txt", "y\n")] {
            fs::create_dir_all(repo.join(path).parent().unwrap()).unwrap();
            fs::write(repo.join(path), content).unwrap();
        }
        home.real(&repo, &["add", "-A"]);
        home.real(&repo, &["commit", "-q", "-m", "clean files"]);
        fs::write(repo.join(PAYLOAD), payload()).unwrap();
        fs::write(repo.join(RESTORED), suspected()).unwrap();
        home.real(&repo, &["commit", "-q", "-a", "-m", "a payload"]);
        for form in forms {
            home.real(&repo, form);
        }
        let read = |args: &[&str]| run_in(&home.git, args, &repo, &home.variables());
        let readable = read(&["status", "--porcelain"]).success();
        if readable {
            fs::write(repo.join(STAGED), dropped_beside_the_fonts()).unwrap();
            home.real(&repo, &["add", STAGED]);
            home.real(&repo, &["rm", "-q", "--cached", UNTRACKED]);
            fs::write(repo.join(EDITED), "after\n").unwrap();
        }
        let shared = || fs::read_dir(repo.join(".git")).unwrap().flatten().filter(|entry| entry.file_name().to_string_lossy().starts_with("sharedindex.")).count();
        let shared_before = shared();
        let done = run_in(Path::new(SAW), &["fix", "."], &repo, &home.variables());
        let said = String::from_utf8_lossy(&done.stdout).into_owned() + &done.said();
        assert!(!said.contains("ABORTED") && readable != said.contains("not read in full"), "{forms:?}: {said}");
        assert!(read(&["diff", "--quiet", "main~1", "security/auto-clean-main", "--", RESTORED]).success(), "{forms:?}: {said}");
        if readable {
            assert!(!said.contains("could not put your uncommitted work"), "{forms:?}: {said}");
            let staged = read(&["diff", "--cached", "--name-status", "main"]);
            assert!(staged.success(), "{forms:?}: {said}");
            assert_eq!(String::from_utf8_lossy(&staged.stdout), format!("D\t{UNTRACKED}\n"), "{forms:?}: {said}");
        }
        assert_eq!(shared(), shared_before, "{forms:?}: {said}");
    }
}
