//! Tests for how a folder's files are named and found. Every byte of each name is kept: two files
//! whose names differ only in bytes that are not UTF-8 are two files, each read by its exact path.
//! A name built beside a listed one reads the file main reads. A name no file can have is recorded
//! as unread.

mod support {
    pub mod folder_readings;
}

use std::fs;

use saw_detect::matchers::FilePath;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_platform::sandbox::Isolated;
use support::folder_readings::folder;

#[test]
fn a_narrowed_name_no_file_can_have_is_recorded_as_unread() {
    let isolated = Isolated::new("unnameable").unwrap();
    let name = SurrogateText::from_code_points(vec![u32::from('a'), 0xD800, u32::from('.'), u32::from('j'), u32::from('s')]);
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![name.clone(), "b.js".into()]);
    assert_eq!(narrowed.files(), [FilePath::new(name.clone()), FilePath::of_text("b.js")]);
    assert_eq!(narrowed.read_text(&FilePath::new(name)), None);
    assert_eq!(narrowed.gaps().read_errors(), ["a\u{fffd}.js: UnicodeEncodeError"]);
}

#[cfg(target_os = "linux")]
mod names_that_are_not_text {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use saw_detect::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of};
    use saw_detect::signatures::Signature;
    use saw_engine::examiner::examine::examine;
    use saw_engine::examiner::folder::Folder;
    use saw_engine::examiner::local::LocalTarget;
    use saw_engine::examiner::matchers::MatcherSet;
    use saw_engine::policy::{PolicyRequest, Switches, resolve};
    use saw_platform::sandbox::Isolated;
    use saw_utils::encodings::surrogate_escape::decoded;

    use super::support::folder_readings::{folder, options};

    fn named(bytes: &[u8]) -> FilePath {
        FilePath::new(decoded(bytes))
    }

    fn write(root: &Path, name: &[u8], text: &str) {
        let path = root.join(OsStr::from_bytes(name));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn names_that_differ_only_in_bytes_that_are_not_utf8_are_each_listed_and_read() {
        let isolated = Isolated::new("names").unwrap();
        let root = isolated.root().join("tree");
        for (name, text) in [(&b"one\xff.js"[..], "first"), (b"two\xfe.js", "second"), (b"two\xfd.js", "third"), (b"two\xef\xbf\xbd.js", "fourth")] {
            write(&root, name, text);
        }
        let reading = folder(&root, 1000);
        let mut files = reading.files();
        files.sort();
        assert_eq!(files, [named(b"one\xff.js"), named(b"two\xfd.js"), named(b"two\xfe.js"), named(b"two\xef\xbf\xbd.js")]);
        assert_eq!(reading.read_text(&named(b"one\xff.js")).as_deref(), Some("first"));
        assert_eq!(reading.read_text(&named(b"two\xfe.js")).as_deref(), Some("second"));
        assert_eq!(reading.read_bytes(&named(b"two\xfd.js"), None).as_deref(), Some(&b"third"[..]));
        assert_eq!(reading.source_windows(&named(b"two\xef\xbf\xbd.js")), [(0, "fourth".to_string())]);
        assert!(reading.gaps().read_errors().is_empty());
    }

    #[test]
    fn files_in_folders_whose_names_differ_only_in_bytes_that_are_not_utf8_are_each_read() {
        let isolated = Isolated::new("folders").unwrap();
        for (name, text) in [(&b"d\xff/x.js"[..], "under ff"), (b"d\xfe/x.js", "under fe")] {
            write(isolated.root(), name, text);
        }
        let reading = folder(isolated.root(), 1000);
        let mut files = reading.files();
        files.sort();
        assert_eq!(files, [named(b"d\xfe/x.js"), named(b"d\xff/x.js")]);
        assert_eq!(reading.read_text(&named(b"d\xff/x.js")).as_deref(), Some("under ff"));
        assert_eq!(reading.read_text(&named(b"d\xfe/x.js")).as_deref(), Some("under fe"));
        assert!(reading.gaps().read_errors().is_empty());
    }

    #[test]
    fn a_walk_from_a_folder_whose_name_is_not_text_reads_that_folder_and_never_a_look_alike() {
        let isolated = Isolated::new("within").unwrap();
        for (name, text) in [(&b"d\xff/x.js"[..], "inside"), (b"d\xfe/x.js", "look-alike"), (b"d\xef\xbf\xbd/x.js", "replacement")] {
            write(isolated.root(), name, text);
        }
        let within = Path::new(OsStr::from_bytes(b"d\xff")).to_path_buf();
        let reading = Folder::new(isolated.root().to_path_buf(), "folder".into(), Some(within), &options(1000));
        assert_eq!(reading.files(), [named(b"d\xff/x.js")]);
        assert_eq!(reading.read_text(&named(b"d\xff/x.js")).as_deref(), Some("inside"));
        assert!(reading.gaps().read_errors().is_empty());
    }

    #[test]
    fn a_narrowed_name_that_is_not_text_is_read_by_its_exact_path_before_any_walk() {
        let isolated = Isolated::new("narrowed-names").unwrap();
        write(isolated.root(), b"one\xff.js", "first");
        write(isolated.root(), b"one\xfe.js", "look-alike");
        let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![decoded(b"one\xff.js")]);
        assert_eq!(narrowed.files(), [named(b"one\xff.js")]);
        assert_eq!(narrowed.read_text(&named(b"one\xff.js")).as_deref(), Some("first"));
        assert_eq!(narrowed.read_bytes(&named(b"one\xff.js"), None).as_deref(), Some(&b"first"[..]));
        assert!(narrowed.gaps().read_errors().is_empty());
    }

    #[test]
    fn a_name_built_beside_a_listed_name_reads_the_file_beside_it_and_never_a_look_alike() {
        let isolated = Isolated::new("built-beside-exact").unwrap();
        for (folder_name, text) in [(&b"p\xff"[..], "beside"), (b"p\xfe", "look-alike"), (b"p\xef\xbf\xbd", "replacement")] {
            write(isolated.root(), &[folder_name, b"/.vscode/tasks.json"].concat(), text);
        }
        write(isolated.root(), b"p\xff/.vscode/settings.json", "{}");
        write(isolated.root(), b"p\xfe/.vscode/settings.json", "{}");
        let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![decoded(b"p\xff/.vscode/settings.json"), decoded(b"p\xfe/.vscode/settings.json")]);
        let [ff, fe] = [named(b"p\xff/.vscode/settings.json"), named(b"p\xfe/.vscode/settings.json")];
        assert_eq!(narrowed.read_text(&ff.beside("tasks.json")).as_deref(), Some("beside"));
        assert_eq!(narrowed.read_text(&fe.beside("tasks.json")).as_deref(), Some("look-alike"));
        assert_eq!(narrowed.read_text(&FilePath::of_text("p\u{fffd}/.vscode/tasks.json")).as_deref(), Some("replacement"));
        assert!(narrowed.gaps().read_errors().is_empty());
    }

    /// Finds every file whose text is `marker`, at the path the target lists.
    struct MarkerMatcher;

    impl Matcher for MarkerMatcher {
        fn handles(&self) -> &'static str {
            "content"
        }

        fn partitionable(&self) -> bool {
            true
        }

        fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
            let marked = target.files().into_iter().filter(|file| target.read_text(file).as_deref() == Some("marker"));
            Ok(marked.map(|file| MatchedFinding { finding: finding_of(&signatures[0], &file), matched_text: None }).collect())
        }
    }

    #[test]
    fn a_marker_behind_a_name_written_alike_is_found_at_the_path_main_names_it_by() {
        let isolated = Isolated::new("marker-behind-a-decoy").unwrap();
        let tree = isolated.folder("tree").unwrap();
        for (name, text) in [(&b"a\xff.js"[..], "marker"), (b"a\xfe.js", "decoy"), (b"a\xef\xbf\xbd.js", "decoy"), (b"d\xfe/x.js", "decoy"), (b"d\xff/x.js", "marker")] {
            write(&tree, name, text);
        }
        let config = isolated.file("saw.yml", b"{}\n").unwrap();
        let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
        let policy = resolve(&request).policy.unwrap();
        let target = LocalTarget::new(folder(&tree, 1000), &options(1000), isolated.root().join("home"), None);
        let evidence = examine(&target, &MatcherSet::new(vec![Box::new(MarkerMatcher)]), policy.signatures());
        let mut found: Vec<_> = evidence.by_matcher["content"].iter().map(|finding| finding.path.clone()).collect();
        found.sort_by_key(|path| path.code_points());
        assert_eq!(found, [decoded(b"a\xff.js"), decoded(b"d\xff/x.js")]);
        assert_eq!(found[0].code_points(), [u32::from('a'), 0xDCFF, u32::from('.'), u32::from('j'), u32::from('s')]);
        assert!(evidence.read_errors.is_empty());
    }
}

#[test]
fn a_name_built_beside_a_listed_name_written_with_a_replacement_character_reads_the_file_beside_it() {
    let isolated = Isolated::new("built-beside").unwrap();
    let vscode = isolated.root().join("p\u{fffd}").join(".vscode");
    fs::create_dir_all(&vscode).unwrap();
    fs::write(vscode.join("settings.json"), "{}").unwrap();
    fs::write(vscode.join("tasks.json"), "beside").unwrap();
    let settings = FilePath::of_text("p\u{fffd}/.vscode/settings.json");
    let narrowed = folder(isolated.root(), 1000).narrowed_to(vec![settings.exact().clone()]);
    assert_eq!(narrowed.read_text(&settings.beside("tasks.json")).as_deref(), Some("beside"));
    assert!(narrowed.gaps().read_errors().is_empty());
}
