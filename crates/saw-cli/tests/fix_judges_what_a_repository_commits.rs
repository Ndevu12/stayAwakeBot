#![cfg(unix)]
//! `saw fix` cleans a payload committed in a build or package folder, as `saw scan` reports it there.

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const FIX_BRANCH: &str = "security/auto-clean-main";
const CLEAN: &str = "module.exports = 1;\n";

/// The loader sample saw confirms, every piece joined at run time.
fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s", "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"].concat()
}

/// Commit one file in the repository.
fn commit(home: &Home, repo: &Path, name: &str, content: &str) {
    fs::create_dir_all(repo.join(name).parent().unwrap()).unwrap();
    fs::write(repo.join(name), content).unwrap();
    home.real(repo, &["add", "-A"]);
    home.real(repo, &["commit", "-q", "-m", "change"]);
}

#[test]
fn a_fix_restores_a_file_infected_in_a_folder_of_build_output_or_packages() {
    for (count, name) in ["dist/index.js", "web/build/app.js", "node_modules/kit/index.js"].iter().enumerate() {
        let home = Home::new(Isolated::new(&format!("fix-committed-{count}")).unwrap());
        let repo = home.repository("project");
        commit(&home, &repo, name, CLEAN);
        commit(&home, &repo, name, &format!("{}{}{}\n", CLEAN.trim_end(), " ".repeat(300), loader_line()));
        let done = run_in(Path::new(SAW), &["fix", "."], &repo, &home.variables());
        let said = String::from_utf8_lossy(&done.stdout).into_owned() + &done.said();
        let stored = run_in(&home.git, &["show", &format!("{FIX_BRANCH}:{name}")], &repo, &home.variables());
        assert_eq!(String::from_utf8_lossy(&stored.stdout), CLEAN, "{name}: {said}");
        assert!(!said.contains("no longer carries it") && !said.contains("'main' is clean"), "{name}: {said}");
    }
}

#[test]
fn a_payload_a_fix_cannot_take_out_of_such_a_folder_is_left_for_the_operator() {
    for (count, name) in ["src/index.js", "dist/index.js", "node_modules/kit/index.js"].iter().enumerate() {
        let home = Home::new(Isolated::new(&format!("fix-committed-left-{count}")).unwrap());
        let repo = home.repository("project");
        commit(&home, &repo, name, &format!("{}\n", loader_line()));
        let done = run_in(Path::new(SAW), &["fix", "."], &repo, &home.variables());
        let said = String::from_utf8_lossy(&done.stdout).into_owned() + &done.said();
        assert!(said.contains("1 confirmed finding(s) need manual review") && said.contains(name), "{name}: {said}");
        assert!(!said.contains("no longer carries it") && !said.contains("'main' is clean"), "{name}: {said}");
    }
}

#[test]
fn a_payload_committed_in_a_folder_git_ignores_is_named_also_when_a_merge_brought_it_in() {
    for by_a_merge in [false, true] {
        let home = Home::new(Isolated::new(&format!("fix-ignored-folder-{by_a_merge}")).unwrap());
        let repo = home.repository("project");
        let loader = format!("{}\n", loader_line());
        if by_a_merge {
            home.real(&repo, &["switch", "-q", "-c", "side"]);
            commit(&home, &repo, "side.txt", "side\n");
            home.real(&repo, &["switch", "-q", "main"]);
            commit(&home, &repo, "src/index.js", &loader);
            home.real(&repo, &["merge", "-q", "--no-ff", "--no-commit", "side"]);
        } else {
            commit(&home, &repo, "src/index.js", &loader);
        }
        commit(&home, &repo, "dist/index.js", &loader);
        commit(&home, &repo, ".gitignore", "dist/\n");
        let done = run_in(Path::new(SAW), &["fix", "."], &repo, &home.variables());
        let said = String::from_utf8_lossy(&done.stdout).into_owned() + &done.said();
        assert!(said.contains("2 confirmed finding(s) need manual review"), "by a merge {by_a_merge}: {said}");
        assert!(said.contains("src/index.js") && said.contains("dist/index.js"), "by a merge {by_a_merge}: {said}");
        let on_the_branch = run_in(&home.git, &["diff", "--name-only", "main", FIX_BRANCH], &repo, &home.variables());
        let changed = run_in(&home.git, &["status", "--porcelain", "--ignored"], &repo, &home.variables());
        assert!(on_the_branch.success(), "by a merge {by_a_merge}: {}", on_the_branch.said());
        assert_eq!(String::from_utf8_lossy(&on_the_branch.stdout), "", "by a merge {by_a_merge}: changes on the fix branch");
        assert_eq!(String::from_utf8_lossy(&changed.stdout), " D dist/index.js\n", "by a merge {by_a_merge}: changed files");
        assert!(said.contains("removed dist"), "by a merge {by_a_merge}: {said}");
    }
}
