//! An autorun entry's program is graded by where it lives and attributed to its owner.

use std::cell::RefCell;
use std::path::Path;

use saw_domains::host::autorun::provenance::{AutorunEntry, Machine, PathClass, SawsOwn, attribute, classify_path};
use saw_platform::files::LocalDisk;
use saw_platform::programs::{Asker, Finished};
use saw_platform::sandbox::Isolated;

struct Answering {
    dpkg: Option<&'static str>,
    asked: RefCell<Vec<String>>,
}

impl Asker for Answering {
    fn ask(&self, argv: &[String]) -> Option<Finished> {
        self.asked.borrow_mut().push(argv[0].clone());
        let printed = if argv[0] == "dpkg" { self.dpkg? } else { return None };
        Some(Finished { code: Some(0), stdout: printed.as_bytes().to_vec(), stderr: Vec::new() })
    }
}

struct NothingOurs;

impl SawsOwn for NothingOurs {
    fn is_installed_hook(&self, _script: &str) -> bool {
        false
    }

    fn is_saws_schedule(&self, _path: &Path) -> bool {
        false
    }
}

#[test]
fn a_program_is_graded_by_the_folder_it_lives_in() {
    let sandbox = Isolated::new("provenance-grade").unwrap();
    let env = sandbox.sandbox().env();
    let disk = LocalDisk::new(env.home());
    let grade = |path: &str| classify_path(path, env, &disk).unwrap();
    assert_eq!(grade("C:\\Users\\u\\Downloads\\x.exe"), PathClass::Untrusted);
    assert_eq!(grade("C:\\Windows\\System32\\x.exe"), PathClass::Trusted);
    if cfg!(unix) {
        assert_eq!(grade("/usr/bin/x"), PathClass::Trusted);
        assert_eq!(grade("~/x/node_modules/a"), PathClass::Untrusted);
        assert_eq!(grade("/usr/../tmp/x"), PathClass::Untrusted);
        assert_eq!(grade("/srv/x"), PathClass::Unknown);
    }
}

#[test]
fn an_entry_is_attributed_to_the_package_that_owns_its_program() {
    let sandbox = Isolated::new("provenance-owner").unwrap();
    let env = sandbox.sandbox().env();
    let disk = LocalDisk::new(env.home());
    let programs = Answering { dpkg: Some("coreutils: /usr/bin/x\n"), asked: RefCell::new(Vec::new()) };
    let machine = Machine { env, disk: &disk, programs: &programs, saws_own: &NothingOurs };
    let path = sandbox.root().join("unit.service");
    let entry = AutorunEntry { location: "systemd-user", path: &path, exec_path: Some("/srv/x"), script: "" };
    let found = attribute(&entry, &machine).unwrap();
    assert_eq!(found.owner.as_deref(), Some("coreutils"));
    assert!(found.attributed());
    let nothing = AutorunEntry { exec_path: None, ..entry };
    assert!(!attribute(&nothing, &machine).unwrap().attributed());
}
