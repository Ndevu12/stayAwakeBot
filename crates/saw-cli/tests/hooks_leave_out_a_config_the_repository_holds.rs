//! Tests that a hook leaves out, with a message, a config the repository it judges holds, and uses it in
//! every other repository.

#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::Output;
use support::hooked_repository::Hooked;
use support::payload_repository::{NO_COMMIT, commit_the_payload, git, repository_named, saw};

const INSIDE: &str = "the config your hooks scan with is inside this repository or one it is a submodule of";
const NAME_A_COPY: &str = "saw hook install -c <your config>";
const INSIDE_A_REPOSITORY: &str = "that config is inside the repository";

/// The signatures the payload sample matches.
const SAMPLE_SIGNATURES: [&str; 7] = [
    "loader-decoder-fn",
    "loader-fromcharcode-127",
    "loader-global-bang",
    "loader-require-escapes-esm",
    "loader-require-hijack",
    "loader-seed-var",
    "obfuscated-source-file",
];

/// Give a config that allows the payload sample.
fn allowing_the_sample() -> String {
    let rules: Vec<String> = SAMPLE_SIGNATURES.iter().map(|id| format!("  - signature: {id}\n")).collect();
    format!("allowlist:\n{}", rules.concat())
}

/// Make a repository holding the payload, whose hooks scan with a config that allows it.
fn holding_an_allowed_payload(name: &str) -> Hooked {
    let hooked = Hooked::with_config(Isolated::new(name).unwrap(), &allowing_the_sample());
    commit_the_payload(&hooked.sandbox, &hooked.repo);
    hooked
}

fn both_hooks(hooked: &Hooked) -> [Output; 2] {
    [hooked.clone_hook(), hooked.push_hook()]
}

fn assert_the_config_applies(hooked: &Hooked) {
    for done in both_hooks(hooked) {
        assert_eq!(done.code, Some(0), "{}", done.said());
        assert!(!done.said().contains(INSIDE), "{}", done.said());
    }
}

fn assert_the_config_is_left_out(hooked: &Hooked) {
    for done in both_hooks(hooked) {
        assert_eq!(done.code, Some(1), "{}", done.said());
        for words in ["WORM DETECTED", INSIDE, NAME_A_COPY] {
            assert!(done.said().contains(words), "{words}: {}", done.said());
        }
    }
}

/// Move the config to a path, leaving nothing behind.
fn config_moved_to(hooked: &mut Hooked, path: PathBuf) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::rename(&hooked.config, &path).unwrap();
    hooked.config = path;
}

#[test]
fn a_config_the_repository_holds_is_left_out() {
    let mut hooked = holding_an_allowed_payload("config-inside");
    assert_the_config_applies(&hooked);
    let inside = hooked.repo.join("config/security.yml");
    config_moved_to(&mut hooked, inside);
    assert_the_config_is_left_out(&hooked);
}

#[test]
fn a_config_in_the_git_folder_is_left_out() {
    let mut hooked = holding_an_allowed_payload("config-in-git-folder");
    let inside = hooked.repo.join(".git/saw.yml");
    config_moved_to(&mut hooked, inside);
    assert_the_config_is_left_out(&hooked);
}

#[test]
fn a_link_that_leads_into_the_repository_is_followed() {
    let mut hooked = holding_an_allowed_payload("config-link-inside");
    let named = hooked.config.clone();
    let inside = hooked.repo.join("saw.yml");
    config_moved_to(&mut hooked, inside.clone());
    symlink(&inside, &named).unwrap();
    hooked.config = named;
    assert_the_config_is_left_out(&hooked);
}

#[test]
fn a_link_the_repository_holds_on_the_way_to_the_config_counts() {
    let mut hooked = holding_an_allowed_payload("config-link-on-the-way");
    let kept = hooked.config.parent().unwrap().to_path_buf();
    let (within, outer) = (hooked.repo.join("operator"), kept.with_file_name("outer"));
    symlink(&kept, &within).unwrap();
    symlink(&within, &outer).unwrap();
    hooked.config = outer.join("saw.yml");
    assert_the_config_is_left_out(&hooked);
}

#[test]
fn a_config_in_another_worktree_of_the_repository_is_left_out() {
    let mut hooked = holding_an_allowed_payload("config-in-a-worktree");
    let linked = hooked.repo.with_file_name("linked");
    git(&hooked.sandbox, &hooked.repo, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    config_moved_to(&mut hooked, linked.join("config/security.yml"));
    assert_the_config_is_left_out(&hooked);
    let inside_the_first = hooked.repo.join("saw.yml");
    config_moved_to(&mut hooked, inside_the_first);
    hooked.repo = linked;
    assert_the_config_is_left_out(&hooked);
}

/// Make the repository a submodule of a new one, its git folder kept in the new one's or in its own folder,
/// and give the new repository's folder.
fn made_a_submodule(hooked: &mut Hooked, git_folder_in_the_tree: bool) -> PathBuf {
    let above = repository_named(&hooked.sandbox, "above".as_ref());
    let source = hooked.repo.to_str().unwrap().to_string();
    if git_folder_in_the_tree {
        git(&hooked.sandbox, &above, &["clone", "-q", &source, "sub"]);
    }
    git(&hooked.sandbox, &above, &["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", &source, "sub"]);
    git(&hooked.sandbox, &above, &["commit", "-q", "-m", "a submodule"]);
    hooked.repo = above.join("sub");
    assert_eq!(hooked.repo.join(".git").is_dir(), git_folder_in_the_tree);
    above
}

#[test]
fn a_config_in_the_repository_a_submodule_belongs_to_is_left_out() {
    for (name, git_folder_in_the_tree) in [("config-above-a-submodule", false), ("config-above-a-submodule-in-the-tree", true)] {
        let mut hooked = holding_an_allowed_payload(name);
        let above = made_a_submodule(&mut hooked, git_folder_in_the_tree);
        assert_the_config_applies(&hooked);
        config_moved_to(&mut hooked, above.join("config/security.yml"));
        assert_the_config_is_left_out(&hooked);
    }
}

#[test]
fn a_submodule_is_judged_alike_in_every_worktree_of_the_repository_it_belongs_to() {
    let mut hooked = holding_an_allowed_payload("config-above-in-a-worktree");
    let above = made_a_submodule(&mut hooked, false);
    let second = above.with_file_name("second");
    git(&hooked.sandbox, &above, &["worktree", "add", "-q", "--detach", second.to_str().unwrap()]);
    git(&hooked.sandbox, &second, &["-c", "protocol.file.allow=always", "submodule", "--quiet", "update", "--init"]);
    config_moved_to(&mut hooked, above.join("saw.yml"));
    hooked.repo = second.join("sub");
    assert_the_config_is_left_out(&hooked);
    let outside = second.with_file_name("outside");
    git(&hooked.sandbox, &hooked.repo, &["worktree", "add", "-q", "--detach", outside.to_str().unwrap()]);
    hooked.repo = outside;
    assert_the_config_is_left_out(&hooked);
}

#[test]
fn a_clone_kept_inside_the_configs_repository_still_uses_it() {
    let mut hooked = holding_an_allowed_payload("config-above-a-clone");
    let above = repository_named(&hooked.sandbox, "above".as_ref());
    git(&hooked.sandbox, &above, &["clone", "-q", hooked.repo.to_str().unwrap(), "own"]);
    fs::write(above.join(".gitmodules"), "[submodule \"other\"]\n\tpath = other\n").unwrap();
    hooked.repo = above.join("own");
    config_moved_to(&mut hooked, above.join("saw.yml"));
    assert_the_config_applies(&hooked);
}

#[test]
fn a_config_in_a_repository_of_its_own_applies_in_every_other() {
    let mut hooked = holding_an_allowed_payload("config-in-its-own-repository");
    let own = repository_named(&hooked.sandbox, "dotfiles".as_ref());
    config_moved_to(&mut hooked, own.join("saw.yml"));
    assert_the_config_applies(&hooked);
}

#[test]
fn a_signatures_file_the_repository_holds_is_left_out() {
    let hooked = holding_an_allowed_payload("signatures-inside");
    let naming = |file: &Path| format!("settings:\n  signatures_path: {}\n", file.display());
    let harmless = "version: 1\nsignatures:\n  - id: only-this\n    category: code-loader\n    severity: critical\n    confidence: confirmed\n    matcher: content\n    pattern: 'never written anywhere'\n    description: test\n";
    let outside = hooked.config.with_file_name("signatures.yml");
    fs::write(&outside, harmless).unwrap();
    fs::write(&hooked.config, naming(&outside)).unwrap();
    assert_the_config_applies(&hooked);
    let inside = hooked.repo.join("signatures.yml");
    fs::write(&hooked.config, naming(&inside)).unwrap();
    for held in [harmless, "not a signatures file"] {
        fs::write(&inside, held).unwrap();
        assert_the_config_is_left_out(&hooked);
    }
}

#[test]
fn the_config_the_install_recorded_is_left_out_too() {
    let mut hooked = holding_an_allowed_payload("config-inside-recorded");
    let inside = hooked.repo.join("config/security.yml");
    config_moved_to(&mut hooked, inside);
    let installed = saw(&hooked.sandbox, &hooked.repo, &["hook", "install", "--config", "config/security.yml"], None);
    assert!(installed.success(), "{}", installed.said());
    let done = saw(&hooked.sandbox, &hooked.repo, &["hook", "run", "post-checkout", NO_COMMIT, &hooked.head(), "1"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert!(done.said().contains(INSIDE), "{}", done.said());
}

#[test]
fn installing_with_a_config_a_repository_holds_says_where_it_is_not_in_use() {
    let hooked = Hooked::with_config(Isolated::new("install-config-inside").unwrap(), "allowlist: []\n");
    fs::copy(&hooked.config, hooked.repo.join("saw.yml")).unwrap();
    for (config, said) in [(hooked.config.clone(), false), (hooked.repo.join("saw.yml"), true)] {
        let installed = saw(&hooked.sandbox, &hooked.repo, &["hook", "install", "--config", config.to_str().unwrap()], None);
        assert!(installed.success(), "{}", installed.said());
        let report = String::from_utf8_lossy(&installed.stdout).into_owned();
        assert!(report.contains("scanning with your config"), "{report}");
        assert_eq!(report.contains(INSIDE_A_REPOSITORY), said, "{report}");
    }
}
