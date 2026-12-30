//! Tests that an installed application holding JavaScript whose signed files changed is reported with
//! the files, that an intact or unsigned one is not, and that a seal giving no answer is said.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_domains::host::app_bundle::seal::{bundles_holding_javascript, check_app_seals, BundleSearch, Seal, SealedChange};
use saw_domains::host::models::{is_rotation_unsafe, APP_BUNDLE_SEAL_CHANGED_ID, APP_BUNDLE_SEAL_UNREAD_ID};
use saw_platform::programs::{Asker, Finished};
use saw_platform::sandbox::Isolated;

/// Answers each bundle with the code and error text given for its name, and keeps every command asked.
struct Codesign {
    answers: HashMap<String, (i32, String)>,
    asked: RefCell<Vec<Vec<String>>>,
}

impl Asker for Codesign {
    fn ask(&self, argv: &[String]) -> Option<Finished> {
        self.asked.borrow_mut().push(argv.to_vec());
        let name = Path::new(argv.last()?).file_name()?.to_string_lossy().into_owned();
        let (code, said) = self.answers.get(&name)?;
        Some(Finished { code: Some(*code), stdout: Vec::new(), stderr: said.clone().into_bytes() })
    }
}

fn finished(code: i32, said: &str) -> Finished {
    Finished { code: Some(code), stdout: Vec::new(), stderr: said.as_bytes().to_vec() }
}

/// What the code-signing tool writes for a changed bundle: its verdict to the error stream, each file to the output.
fn changed_bundle(files: &str) -> Finished {
    Finished { code: Some(1), stdout: files.as_bytes().to_vec(), stderr: b"X.app: a sealed resource is missing or invalid\n".to_vec() }
}

fn holding(file: &Path) {
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, "x").unwrap();
}

#[test]
fn what_the_code_signing_tool_says_is_read_as_the_seal() {
    assert_eq!(Seal::from_verification(&finished(0, "X.app: valid on disk\n")), Seal::Intact);
    let changed = "file added: /A/X.app/Contents/Resources/a.js\nfile modified: /A/X.app/Contents/Resources/app/main.js\nfile missing: /A/X.app/Contents/Resources/b.rtf\n";
    assert_eq!(
        Seal::from_verification(&changed_bundle(changed)),
        Seal::Changed(vec![
            (SealedChange::Added, "/A/X.app/Contents/Resources/a.js".into()),
            (SealedChange::Modified, "/A/X.app/Contents/Resources/app/main.js".into()),
            (SealedChange::Missing, "/A/X.app/Contents/Resources/b.rtf".into()),
        ])
    );
    assert_eq!(Seal::from_verification(&finished(1, "X.app: code object is not signed at all\n")), Seal::Unsigned);
    for said in ["/A/X.app: invalid signature (code or signature have been modified)\nIn architecture: x86_64\n", "/A/X.app: main executable failed strict validation\n"] {
        assert_eq!(Seal::from_verification(&finished(1, said)), Seal::Changed(vec![(SealedChange::Modified, "/A/X.app".into())]), "{said}");
    }
    let nested = "/A/X.app: invalid signature (code or signature have been modified)\nIn subcomponent: /A/X.app/Contents/Frameworks/X Helper.app\nIn architecture: x86_64\n";
    assert_eq!(Seal::from_verification(&finished(1, nested)), Seal::Changed(vec![(SealedChange::Modified, "/A/X.app/Contents/Frameworks/X Helper.app".into())]));
    assert_eq!(Seal::from_verification(&finished(1, "X.app: resource envelope is obsolete\n")), Seal::Unread("X.app: resource envelope is obsolete".to_string()));
}

#[test]
fn each_bundle_holding_javascript_is_verified_and_a_changed_or_unanswered_one_is_reported() {
    let sandbox = Isolated::new("app-seal").unwrap();
    let apps = sandbox.folder("Applications").unwrap();
    holding(&apps.join("Changed.app/Contents/Resources/app/main.js"));
    holding(&apps.join("Tools/Packed.app/Contents/Resources/app.asar"));
    holding(&apps.join("Intact.app/Contents/Resources/app/main.js"));
    holding(&apps.join("Native.app/Contents/MacOS/native"));
    holding(&apps.join("Suite.app/Contents/Applications/Child.app/Contents/Resources/app.asar"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&apps, apps.join("Applications")).unwrap();
    let found = bundles_holding_javascript(std::slice::from_ref(&apps)).found;
    let child = apps.join("Suite.app/Contents/Applications/Child.app");
    assert_eq!(found, [apps.join("Changed.app"), apps.join("Intact.app"), child.clone(), apps.join("Tools/Packed.app")]);
    let main = apps.join("Changed.app/Contents/Resources/app/main.js");
    let codesign = Codesign {
        answers: HashMap::from([
            ("Changed.app".to_string(), (1, format!("Changed.app: a sealed resource is missing or invalid\nfile modified: {}\n", main.display()))),
            ("Intact.app".to_string(), (0, "Intact.app: valid on disk\n".to_string())),
            ("Child.app".to_string(), (0, "Child.app: valid on disk\n".to_string())),
        ]),
        asked: RefCell::new(Vec::new()),
    };
    let issues = check_app_seals(&[apps.clone()], &codesign);
    let asked = codesign.asked.borrow();
    assert_eq!(asked.len(), 4);
    assert!(asked.iter().all(|argv| argv[..4] == ["/usr/bin/codesign", "--verify", "--deep", "-v"]), "{asked:?}");
    assert_eq!(issues.iter().map(|issue| issue.id.as_str()).collect::<Vec<_>>(), [APP_BUNDLE_SEAL_CHANGED_ID, APP_BUNDLE_SEAL_UNREAD_ID]);
    let changed = issues[0].detail.with_surrogates_replaced();
    assert!(changed.contains("Changed.app differs from what its publisher signed: ") && changed.contains("main.js"), "{changed}");
    assert!(issues[1].detail.with_surrogates_replaced().contains("Packed.app"), "{:?}", issues[1].detail);
    assert!(is_rotation_unsafe(APP_BUNDLE_SEAL_UNREAD_ID) && issues[1].remediation.with_surrogates_replaced().contains("Do not rotate credentials yet"), "{:?}", issues[1].remediation);
}

#[cfg(unix)]
#[test]
fn a_folder_the_search_cannot_list_is_named_with_the_seals_that_gave_no_answer() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Isolated::new("app-seal-locked").unwrap();
    let apps = sandbox.folder("Applications").unwrap();
    let locked = apps.join("Locked");
    holding(&locked.join("Hidden.app/Contents/Resources/app.asar"));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let listable = fs::read_dir(&locked).is_ok();
    let search = bundles_holding_javascript(&[apps.clone(), sandbox.root().join("absent")]);
    let codesign = Codesign { answers: HashMap::new(), asked: RefCell::new(Vec::new()) };
    let issues = check_app_seals(&[apps.clone()], &codesign);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if listable {
        return;
    }
    assert_eq!(search, BundleSearch { found: Vec::new(), unlistable: vec![locked] });
    assert_eq!(issues.len(), 1, "{issues:?}");
    let said = issues[0].detail.with_surrogates_replaced();
    assert!(issues[0].id == APP_BUNDLE_SEAL_UNREAD_ID && said.starts_with("These folders could not be read") && said.contains("Locked"), "{said}");
}

#[cfg(target_os = "macos")]
mod with_the_system_tool {
    use saw_platform::programs::SystemAsker;

    use super::*;

    /// Build a bundle holding JavaScript whose program carries no signature, signed ad hoc when asked.
    fn bundle(apps: &Path, signed: bool) -> PathBuf {
        let app = apps.join("T.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::copy("/usr/bin/true", app.join("Contents/MacOS/t")).unwrap();
        let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>t</string><key>CFBundleIdentifier</key><string>test.seal</string></dict></plist>\n";
        fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        holding(&app.join("Contents/Resources/app/main.js"));
        let codesign = |args: &[&str], path: &Path| {
            let argv: Vec<String> = ["/usr/bin/codesign"].iter().chain(args).map(|part| part.to_string()).chain([path.to_string_lossy().into_owned()]).collect();
            assert!(SYSTEM.ask(&argv).is_some_and(|done| done.succeeded()), "{argv:?}");
        };
        codesign(&["--remove-signature"], &app.join("Contents/MacOS/t"));
        if signed {
            codesign(&["-s", "-", "--force"], &app);
        }
        app
    }

    /// Runs the system's programs for these tests.
    const SYSTEM: SystemAsker = SystemAsker { timeout: std::time::Duration::from_secs(60) };

    #[test]
    fn a_signed_bundle_is_clean_until_its_javascript_changes_and_an_unsigned_one_is_not_reported() {
        let asker = SYSTEM;
        let sandbox = Isolated::new("app-seal-system").unwrap();
        let apps = sandbox.folder("signed").unwrap();
        let app = bundle(&apps, true);
        assert!(check_app_seals(&[apps.clone()], &asker).is_empty());
        fs::write(app.join("Contents/Resources/app/main.js"), "x\nmore()\n").unwrap();
        let issues = check_app_seals(&[apps.clone()], &asker);
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].id, APP_BUNDLE_SEAL_CHANGED_ID);
        assert!(issues[0].detail.with_surrogates_replaced().contains("Contents/Resources/app/main.js"), "{:?}", issues[0].detail);
        let unsigned = sandbox.folder("unsigned").unwrap();
        bundle(&unsigned, false);
        assert!(check_app_seals(&[unsigned], &asker).is_empty());
    }
}
