use saw_utils::posix_paths::{PurePosixPath, absolute, code_points, common_path, folder_part, has_extension, join, normalised};

fn shown(points: Vec<u32>) -> String {
    points.into_iter().map(|point| char::from_u32(point).unwrap_or('?')).collect()
}

fn p(text: &str) -> Vec<u32> {
    code_points(text)
}

#[test]
fn paths_join_and_normalise_as_posixpath_does() {
    assert_eq!(shown(join(&p("/opt/a"), &p("b"))), "/opt/a/b");
    assert_eq!(shown(join(&p("/opt/a/"), &p("/etc"))), "/etc");
    assert_eq!(shown(normalised(&p("//a/../b/./c/"))), "//b/c");
    assert_eq!(shown(normalised(&p("///a/.."))), "/");
    assert_eq!(shown(normalised(&p("../a/../../b"))), "../../b");
    assert_eq!(shown(normalised(&p(""))), ".");
    assert_eq!(shown(absolute(&p("x/../y"), &p("/opt/w"))), "/opt/w/y");
}

#[test]
fn an_extension_needs_a_name_before_its_dot() {
    assert!(has_extension(&p("/opt/a/b.js")) && has_extension(&p("a..")) && has_extension(&p("x.d/y.")));
    assert!(!has_extension(&p("/opt/a/.hidden")) && !has_extension(&p("x.d/y")) && !has_extension(&p("..")));
}

#[test]
fn folders_and_shared_paths_read_as_posixpath_reads_them() {
    assert_eq!(shown(folder_part(&p("/opt/a//b"))), "/opt/a");
    assert_eq!(shown(folder_part(&p("//b"))), "//");
    assert_eq!(shown(folder_part(&p("b"))), "");
    assert_eq!(common_path(&p("/opt/a/b"), &p("/opt/a/./c")).map(shown), Some("/opt/a".to_string()));
    assert_eq!(common_path(&p("/opt/a"), &p("opt/a")), None);
}

#[test]
fn a_pure_path_is_relative_only_to_itself_or_a_folder_above_it() {
    let path = PurePosixPath::new(&p("/opt/r/./node_modules//x"));
    assert_eq!(shown(path.relative_to(&PurePosixPath::new(&p("/opt/r/"))).map(|rest| rest.text()).unwrap_or_default()), "node_modules/x");
    assert_eq!(shown(path.relative_to(&path).map(|rest| rest.text()).unwrap_or_default()), ".");
    assert_eq!(path.relative_to(&PurePosixPath::new(&p("/opt/rr"))), None);
    assert_eq!(shown(path.first_parts(2).text()), "/opt/r");
}
