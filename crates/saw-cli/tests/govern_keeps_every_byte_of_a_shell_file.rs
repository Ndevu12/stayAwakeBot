#![cfg(unix)]
//! `saw govern install` and `uninstall` change only saw's own block in a shell startup file.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{Output, real_git, run_in, sandbox_variables, variable};

const BEGIN: &[u8] = b"# >>> saw govern >>>\n";
const END: &[u8] = b"# <<< saw govern <<<\n";

/// Make a sandbox whose home holds a `.bashrc` with this content. Gives the file.
fn with_shell_file(name: &str, content: &[u8]) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    std::os::unix::fs::symlink(real_git(&sandbox), sandbox.folder("git").unwrap().join("git")).unwrap();
    let rc = sandbox.file("home/.bashrc", content).unwrap();
    (sandbox, rc)
}

fn saw_govern(sandbox: &Isolated, action: &str) -> Output {
    let mut variables = sandbox_variables(sandbox);
    variables.push(variable("PATH", sandbox.root().join("git")));
    run_in(Path::new(env!("CARGO_BIN_EXE_saw")), &["govern", action], &sandbox.root().join("home"), &variables)
}

/// Give what a file holds before saw's block, with the block itself.
fn around_the_block(content: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let at = content.windows(BEGIN.len()).rposition(|part| part == BEGIN).expect("the block is there");
    (content[..at].to_vec(), content[at..].to_vec())
}

#[test]
fn every_line_stays_whatever_its_bytes_and_line_ends() {
    let contents: [&[u8]; 5] = [b"export NAME=caf\xe9\nexport KEEP=1\n", b"\xff\xfe\x00\n", b"alias ll='ls -l'\r\nexport A=1\r\n", b"export LAST=1", b""];
    for (at, content) in contents.into_iter().enumerate() {
        let (sandbox, rc) = with_shell_file(&format!("shell-file-bytes-{at}"), content);
        let with_line_end = if content.is_empty() || content.ends_with(b"\n") { content.to_vec() } else { [content, b"\n"].concat() };
        for time in ["first", "second"] {
            let said = saw_govern(&sandbox, "install");
            assert!(said.success(), "{}", said.said());
            let (before, block) = around_the_block(&fs::read(&rc).unwrap());
            assert_eq!(before, with_line_end, "case {at}, {time} install");
            assert!(block.ends_with(END), "case {at}, {time} install");
        }
        assert!(saw_govern(&sandbox, "uninstall").success());
        assert_eq!(fs::read(&rc).unwrap(), with_line_end, "case {at}");
    }
}

#[test]
fn a_block_without_its_last_line_takes_no_other_line_with_it() {
    let content = [b"export A=1\n", BEGIN, b"export KEEP=1\n"].concat();
    let (sandbox, rc) = with_shell_file("shell-file-open-block", &content);
    for _ in 0..2 {
        assert!(saw_govern(&sandbox, "install").success());
        assert_eq!(around_the_block(&fs::read(&rc).unwrap()).0, content);
    }
    assert!(saw_govern(&sandbox, "uninstall").success());
    assert_eq!(fs::read(&rc).unwrap(), content);
}

#[test]
fn a_shell_file_that_cannot_be_read_is_named_and_stays() {
    let (sandbox, rc) = with_shell_file("shell-file-unreadable", b"export KEEP=1\n");
    fs::set_permissions(&rc, fs::Permissions::from_mode(0o200)).unwrap();
    let readable_anyway = fs::read(&rc).is_ok();
    let said = [saw_govern(&sandbox, "install"), saw_govern(&sandbox, "uninstall")];
    fs::set_permissions(&rc, fs::Permissions::from_mode(0o644)).unwrap();
    if !readable_anyway {
        for said in said {
            assert!(!said.success() && said.said().contains(&format!("could not change {}", rc.display())), "{}", said.said());
        }
        assert_eq!(fs::read(&rc).unwrap(), b"export KEEP=1\n");
    }
}
