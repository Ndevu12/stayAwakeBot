use saw_utils::posix_paths::code_points;
use saw_utils::windows_paths::{PureWindowsPath, common_path, folder_part, has_extension, is_absolute, join, normalised, split_root};

fn shown(points: Vec<u32>) -> String {
    points.into_iter().map(|point| char::from_u32(point).unwrap_or('?')).collect()
}

fn p(text: &str) -> Vec<u32> {
    code_points(text)
}

#[test]
fn a_path_splits_into_its_drive_root_and_rest_as_ntpath_splits_it() {
    let split = split_root(&p("//server/share/a"));
    assert_eq!((shown(split.drive), shown(split.root), shown(split.tail)), ("//server/share".into(), "/".into(), "a".into()));
    let long = split_root(&p("\\\\?\\UNC\\srv\\shr\\x"));
    assert_eq!(shown(long.drive), "\\\\?\\UNC\\srv\\shr");
    assert!(is_absolute(&p("c:/x")) && is_absolute(&p("\\\\srv")) && !is_absolute(&p("\\x")) && !is_absolute(&p("c:x")));
}

#[test]
fn paths_join_and_normalise_as_ntpath_does() {
    assert_eq!(shown(join(&p("C:\\a"), &p("b"))), "C:\\a\\b");
    assert_eq!(shown(join(&p("C:\\a"), &p("c:b"))), "c:\\a\\b");
    assert_eq!(shown(join(&p("C:\\a"), &p("D:b"))), "D:b");
    assert_eq!(shown(join(&p("C:"), &p("b"))), "C:b");
    assert_eq!(shown(normalised(&p("C:/a/../../b/./c/"))), "C:\\b\\c");
    assert_eq!(shown(normalised(&p("../a/.."))), "..");
    assert_eq!(shown(normalised(&p(""))), ".");
}

#[test]
fn folders_extensions_and_shared_paths_read_as_ntpath_reads_them() {
    assert_eq!(shown(folder_part(&p("C:\\a\\\\b"))), "C:\\a");
    assert_eq!(shown(folder_part(&p("\\\\srv\\shr\\x"))), "\\\\srv\\shr\\");
    assert!(has_extension(&p("C:\\a\\b.js")) && !has_extension(&p("C:\\a.d\\.hidden")));
    assert_eq!(common_path(&p("C:\\Opt\\A\\b"), &p("c:/opt/a/C")).map(shown), Some("C:\\Opt\\A".to_string()));
    assert_eq!(common_path(&p("C:\\a"), &p("D:\\a")), None);
    assert_eq!(common_path(&p("C:\\a"), &p("C:a")), None);
}

#[test]
fn a_pure_path_is_relative_to_a_folder_above_it_in_any_case() {
    let path = PureWindowsPath::new(&p("C:\\Repo\\Node_Modules\\x"));
    let rest = path.relative_to(&PureWindowsPath::new(&p("c:/repo")));
    assert_eq!(rest.map(|rest| shown(rest.text())), Some("Node_Modules\\x".to_string()));
    assert_eq!(path.relative_to(&PureWindowsPath::new(&p("C:\\Rep"))), None);
    assert_eq!(shown(PureWindowsPath::new(&p("\\\\srv\\shr")).text()), "\\\\srv\\shr\\");
    assert_eq!(shown(PureWindowsPath::new(&p("a/c:b")).first_parts(9).posix_text()), "a/c:b");
}
