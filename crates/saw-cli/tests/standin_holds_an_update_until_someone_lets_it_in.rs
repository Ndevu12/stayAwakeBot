#![cfg(unix)]
//! An update saw holds is neither applied nor run by the real git, nor let in from the environment, and
//! with no one to ask, the stand-in names saw's command that lets it in later.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{linked_asking_a_saw_program_as, run_in, sandbox_variables, script, standin_asking_a_saw_program, variable, work_folder, Output};

const LET_IN: &str = r#"{"scan":{"results":[{"verdict":"suspicious"}]},"next_steps":["Check .claude/settings.json"],"decision":{"choices":["let-in","leave-unchanged"],"let_in":["saw","govern","apply","--accept","c0ffee"],"confirm":"yes""#;

struct Fixture {
    sandbox: Isolated,
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let sandbox = Isolated::new(&format!("standin-held-{name}")).unwrap();
        let dir = work_folder(&sandbox);
        script(&dir.join("real-git"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\n", dir.join("real.log")));
        script(&dir.join("fake-saw"), &format!(
            "#!/bin/sh\nif [ \"$1\" = scan ]; then exit 0; fi\n\
             if [ \"$2\" = prepare ]; then\n\tfor a in \"$@\"; do printf '[%s]' \"$a\"; done >> {prepared:?}; echo >> {prepared:?}\n\
             \tif [ -n \"$SAW_FAKE_LET_IN\" ]; then later=''; case \"$*\" in *--no-one-to-ask*) later=',\"let_in_later\":[\"saw\",\"govern\",\"let-in\"]';; esac; printf '%s%s}}}}\\n' '{LET_IN}' \"$later\"; exit 0; fi\n\
             \t[ -n \"$SAW_FAKE_HELD\" ] && exit 2\n\techo '{{\"schema_version\":1,\"scan\":{{}}}}'; exit 0\nfi\n\
             if [ \"$2\" = apply ]; then echo applied >> {applied:?}; echo '{{\"applied\":true}}'; exit 0; fi\nexit 1\n",
            prepared = dir.join("prepare.log"), applied = dir.join("apply.log")));
        Fixture { sandbox, dir }
    }

    /// Run `git pull` through the stand-in linked under git's name, with saw's scripts and these variables.
    fn pull(&self, extra: &[(&str, &OsString)]) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([variable("SAW_REAL_GIT", self.dir.join("real-git")), variable("SAW_BIN", self.dir.join("fake-saw")), variable("PATH", &self.dir)]);
        variables.retain(|(name, _)| !extra.iter().any(|(given, _)| name == given));
        variables.extend(extra.iter().map(|(name, value)| variable(name, *value)));
        run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), &["pull"], &self.dir, &variables)
    }

    fn systmp(&self) -> PathBuf {
        let tmp = self.dir.join("systmp");
        fs::create_dir_all(&tmp).unwrap();
        tmp
    }

    fn holding(&self) -> PathBuf {
        self.dir.join("holding")
    }

    fn real_ran(&self) -> bool {
        fs::read_to_string(self.dir.join("real.log")).is_ok_and(|ran| !ran.trim().is_empty())
    }

    fn applied(&self) -> bool {
        fs::read_to_string(self.dir.join("apply.log")).is_ok_and(|said| said.contains("applied"))
    }

    fn prepared(&self) -> String {
        fs::read_to_string(self.dir.join("prepare.log")).unwrap_or_default()
    }
}

fn on() -> OsString {
    OsString::from("1")
}

fn empty_folder(folder: &Path) -> bool {
    fs::read_dir(folder).unwrap().count() == 0
}

#[test]
fn a_held_update_runs_neither_apply_nor_the_real_command() {
    let f = Fixture::new("placer");
    let out = f.pull(&[("SAW_GOVERN_HOLDING", &f.holding().into()), ("SAW_FAKE_HELD", &on())]);
    assert!(!out.success(), "{}", out.said());
    assert!(!f.applied(), "a held update is not applied");
    assert!(!f.real_ran(), "a held update does not fall through to the real pull");
}

#[test]
fn system_mode_holds_an_update_without_running_raw_git_and_cleans_up() {
    let f = Fixture::new("system");
    let tmp = f.systmp();
    let out = f.pull(&[("TMPDIR", &tmp.clone().into()), ("SAW_GOVERN_SYSTEM", &on()), ("SAW_FAKE_HELD", &on())]);
    assert!(!out.success(), "a held update exits non-zero");
    assert!(!f.applied() && !f.real_ran());
    assert!(empty_folder(&tmp), "the held update's holding must be removed");
}

#[test]
fn system_mode_names_saws_let_in_for_a_held_update_with_no_one_to_ask() {
    let f = Fixture::new("system-unattended");
    let tmp = f.systmp();
    let out = f.pull(&[("TMPDIR", &tmp.clone().into()), ("SAW_GOVERN_SYSTEM", &on()), ("SAW_FAKE_LET_IN", &on())]);
    assert_ne!(out.code, Some(0));
    let said = out.said();
    assert!(said.contains("saw held this update for review and nothing changed. To review it and let it in: saw govern let-in"), "{said}");
    assert!(!said.contains("--into") && !said.contains("govern apply"), "it named a holding directory: {said}");
    assert!(f.prepared().contains("[--no-one-to-ask]"), "saw was not told no one can be asked");
    assert!(empty_folder(&tmp), "the held update's holding must be removed");
    assert!(!f.real_ran() && !f.applied());
}

#[test]
fn named_by_itself_it_has_saw_check_the_command_in_a_terminal_saw_does_not_cover() {
    let f = Fixture::new("own-name");
    let plain = f.dir.join("plain");
    fs::create_dir_all(&plain).unwrap();
    std::os::unix::fs::symlink(f.dir.join("real-git"), plain.join("git")).unwrap();
    let mut variables = sandbox_variables(&f.sandbox);
    variables.extend([variable("PATH", &plain), variable("SAW_BIN", f.dir.join("fake-saw")), variable("SAW_FAKE_LET_IN", "1")]);
    let out = run_in(&standin_asking_a_saw_program(), &["git", "pull"], &f.dir, &variables);
    assert_ne!(out.code, Some(0));
    assert!(f.prepared().contains("[--tool][git][--][pull]"), "saw was not asked: {}", f.prepared());
    assert!(!f.real_ran(), "the held update ran unchecked");
    assert!(!f.applied(), "a held update was let in without the user");
}

#[test]
fn a_held_update_is_never_let_in_from_the_environment() {
    let f = Fixture::new("environment");
    let decided = OsString::from("run-as-typed");
    let out = f.pull(&[("SAW_GOVERN_HOLDING", &f.holding().into()), ("SAW_FAKE_LET_IN", &on()), ("SAW_GOVERN_DECISION", &decided)]);
    assert_ne!(out.code, Some(0));
    assert!(!f.real_ran(), "a held update ran from the environment");
    assert!(!f.applied(), "a held update was let in without the user");
    assert!(out.said().contains("Check .claude/settings.json"), "{}", out.said());
    assert!(out.said().contains("govern apply --accept c0ffee"), "{}", out.said());
    assert!(!f.prepared().contains("[--no-one-to-ask]"), "a placer's check was kept for let-in");
}

#[test]
fn a_placers_holding_directory_and_what_it_holds_are_left_in_place() {
    for held in [false, true] {
        let f = Fixture::new(if held { "kept-held" } else { "kept-clean" });
        fs::create_dir_all(f.holding()).unwrap();
        fs::write(f.holding().join("notes.txt"), "notes\n").unwrap();
        let flag = if held { "SAW_FAKE_HELD" } else { "SAW_FAKE_CLEAN" };
        let _ = f.pull(&[("SAW_GOVERN_HOLDING", &f.holding().into()), (flag, &on())]);
        assert_eq!(fs::read_to_string(f.holding().join("notes.txt")).unwrap(), "notes\n", "the stand-in never removes a holding folder it did not make");
    }
}
