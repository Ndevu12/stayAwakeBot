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
