//! Reading padded, clean and staircase-formatted modules packed in an application's archive or kept
//! in an editor's extensions.

use std::path::{Path, PathBuf};

use saw_domains::host::app_bundle::check_app_bundles;
use saw_domains::host::app_bundle::marker_scan::{FolderScanner, FolderVerdict};
use saw_domains::host::app_bundle::module_tail::abruptly_padded_line;
use saw_domains::host::app_bundle::roots::BundleBases;
use saw_domains::host::models::{ids_of, HygieneIssue};
use saw_platform::sandbox::Isolated;

fn padded() -> Vec<u8> {
    let mut bytes = b"module.exports = 1;\n".to_vec();
    bytes.extend(std::iter::repeat_n(b' ', 60));
    bytes.extend(std::iter::repeat_n(b'x', 50));
    bytes.push(b'\n');
    bytes
}

fn staircase() -> Vec<u8> {
    let mut bytes = b"const kind = value\n".to_vec();
    for level in 1..=26 {
        bytes.extend(std::iter::repeat_n(b' ', 4 * level));
        bytes.extend(format!("? kind{level} : value{level}\n").as_bytes());
    }
    bytes.extend(b";\n");
    bytes
}

fn archive_of(modules: &[(&str, Vec<u8>)]) -> Vec<u8> {
    archive_with(modules, &[])
}

fn archive_with(modules: &[(&str, Vec<u8>)], others: &[String]) -> Vec<u8> {
    let (mut entries, mut data): (Vec<String>, Vec<u8>) = (Vec::new(), Vec::new());
    for (name, bytes) in modules {
        entries.push(format!("\"{name}\":{{\"size\":{},\"offset\":\"{}\"}}", bytes.len(), data.len()));
        data.extend(bytes);
    }
    entries.extend_from_slice(others);
    archive_of_index(&format!("{{\"files\":{{{}}}}}", entries.join(",")), &data)
}

fn archive_of_index(index: &str, data: &[u8]) -> Vec<u8> {
    let text_size = index.len() as u32;
    let index_size = (text_size + 8).next_multiple_of(4);
    let mut archive = Vec::new();
    for word in [4, index_size, index_size - 4, text_size] {
        archive.extend(word.to_le_bytes());
    }
    archive.extend(index.as_bytes());
    archive.resize(8 + index_size as usize, 0);
    archive.extend(data);
    archive
}

fn link(name: &str, target: &str) -> String {
    format!("\"{name}\":{{\"link\":\"{target}\"}}")
}

fn audited(isolated: &Isolated, archive: &[u8], scanner: Option<FolderScanner<'_>>) -> (Vec<HygieneIssue>, PathBuf) {
    let path = isolated.file("apps/Editor/resources/app.asar", archive).unwrap();
    (check_app_bundles(&bundles_under(&isolated.root().join("apps")), scanner), path)
}

fn named_first(issue: &HygieneIssue, module: &Path) -> bool {
    issue.detail.with_surrogates_replaced().starts_with(&module.display().to_string())
}

fn bundles_under(base: &Path) -> BundleBases {
    BundleBases { bundles: vec![base.to_path_buf()], ..BundleBases::default() }
}

#[test]
fn a_padded_packed_module_is_reported_and_a_staircase_or_a_clean_one_is_not() {
    let isolated = Isolated::new("packed-archive").unwrap();
    let clean = b"function f() { return 1; }\n".repeat(20);
    let archive = archive_of(&[("main.js", padded()), ("formatted.js", staircase()), ("clean.js", clean)]);
    let path = isolated.file("apps/Editor/resources/app.asar", &archive).unwrap();
    let issues = check_app_bundles(&bundles_under(&isolated.root().join("apps")), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(issues[0].detail.with_surrogates_replaced().starts_with(&path.join("main.js").display().to_string()));
}

#[test]
fn a_padding_counts_only_when_it_opens_well_past_the_line_above() {
    let lines = |text: &[u8]| text.split(|byte| *byte == b'\n').map(<[u8]>::to_vec).collect::<Vec<_>>();
    let body = "x".repeat(50);
    assert!(abruptly_padded_line(&lines(format!("a;\n{}{body}", " ".repeat(60)).as_bytes())).is_some());
    assert!(abruptly_padded_line(&lines(format!("a;\n\n{}{body}", " ".repeat(60)).as_bytes())).is_some());
    assert!(abruptly_padded_line(&lines(format!("{}a;\n{}{body}", " ".repeat(40), " ".repeat(60)).as_bytes())).is_none());
    assert!(abruptly_padded_line(&lines(&staircase()[..staircase().len() - 1])).is_none());
    let mut thirteen = vec![format!("{}{body}", " ".repeat(60)).into_bytes()];
    thirteen.extend(std::iter::repeat_n(b"a;".to_vec(), 12));
    assert!(abruptly_padded_line(&thirteen).is_none());
    thirteen.swap(0, 1);
    assert!(abruptly_padded_line(&thirteen).is_some());
}

#[test]
fn a_padded_module_in_an_editor_extension_is_reported() {
    let isolated = Isolated::new("editor-extensions").unwrap();
    let module = isolated.file(".vscode/extensions/publisher.tool-1.0.0/out/extension.js", &padded()).unwrap();
    isolated.file(".vscode/extensions/publisher.other-2.0.0/out/extension.js", &b"function f() { return 1; }\n".repeat(20)).unwrap();
    let bases = BundleBases { extensions: vec![isolated.root().join(".vscode/extensions")], ..BundleBases::default() };
    let issues = check_app_bundles(&bases, None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(issues[0].detail.with_surrogates_replaced().starts_with(&module.display().to_string()));
}

#[test]
fn a_padded_module_eight_folders_below_an_extension_is_reported() {
    let isolated = Isolated::new("editor-extension-depth").unwrap();
    let module = isolated.file(".vscode/extensions/publisher.tool/node_modules/a/node_modules/b/node_modules/c/node_modules/d/index.js", &padded()).unwrap();
    let bases = BundleBases { extensions: vec![isolated.root().join(".vscode/extensions")], ..BundleBases::default() };
    let issues = check_app_bundles(&bases, None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(named_first(&issues[0], &module));
}

#[test]
fn a_module_ninety_nine_thousand_folders_deep_in_an_archive_is_read() {
    let isolated = Isolated::new("packed-archive-deep").unwrap();
    let depth = 99_000;
    let mut index = format!("{{\"files\":{}", "{\"a\":{\"files\":".repeat(depth));
    index.push_str(&format!("{{\"main.js\":{{\"size\":{},\"offset\":\"0\"}}}}{}}}", padded().len(), "}}".repeat(depth)));
    let (issues, _) = audited(&isolated, &archive_of_index(&index, &padded()), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
}

#[test]
fn an_archive_past_its_module_limit_is_partly_examined() {
    let isolated = Isolated::new("packed-archive-limit").unwrap();
    let names: Vec<String> = (0..20_000).map(|at| format!("m{at:05}.js")).collect();
    let mut modules: Vec<(&str, Vec<u8>)> = names.iter().map(|name| (name.as_str(), b"module.exports = 1;\n".to_vec())).collect();
    modules.push(("z.js", padded()));
    let (issues, _) = audited(&isolated, &archive_of(&modules), None);
    assert_eq!(ids_of(&issues), ["app-bundle-partly-examined"]);
}

#[test]
fn a_link_beside_a_padded_module_leaves_it_reported() {
    let isolated = Isolated::new("packed-archive-link").unwrap();
    let clean = b"function f() { return 1; }\n".repeat(20);
    let others = [link("alias.js", "clean.js"), link("tool", "main.js"), link("lib.js", "lib"), "\"lib\":{\"files\":{}}".to_string()];
    let (issues, path) = audited(&isolated, &archive_with(&[("main.js", padded()), ("clean.js", clean)], &others), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(named_first(&issues[0], &path.join("main.js")));
}

#[test]
fn a_javascript_link_to_a_padded_file_of_another_name_is_reported_as_modified() {
    let isolated = Isolated::new("packed-archive-link-target").unwrap();
    let (issues, path) = audited(&isolated, &archive_with(&[("payload.bin", padded())], &[link("index.js", "payload.bin")]), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(named_first(&issues[0], &path.join("index.js")));
}

#[test]
fn a_javascript_link_that_leads_nowhere_is_unreadable_and_the_rest_is_still_read() {
    let isolated = Isolated::new("packed-archive-link-nowhere").unwrap();
    let others = [link("gone.js", "missing.js"), link("up.js", "../outside.js"), link("a.js", "b.js"), link("b.js", "a.js")];
    let (issues, path) = audited(&isolated, &archive_with(&[("main.js", padded())], &others), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module", "app-bundle-module-unreadable"]);
    let detail = issues[1].detail.with_surrogates_replaced();
    for name in ["gone.js", "up.js", "a.js", "b.js"] {
        assert!(detail.contains(&path.join(name).display().to_string()), "{detail}");
    }
}

#[test]
fn a_padded_packed_module_is_not_cleared_under_verify() {
    let isolated = Isolated::new("packed-archive-verify").unwrap();
    let archive = archive_of(&[("main.js", padded())]);
    let clears = |_: &Path| Ok(FolderVerdict { scanned_clean: true, ..FolderVerdict::default() });
    let (issues, _) = audited(&isolated, &archive, Some(&clears));
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module", "app-bundle-scan-blocked"]);
    let (issues, _) = audited(&isolated, &archive, None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
}

#[test]
fn an_evenly_indented_packed_module_with_a_blank_line_above_its_last_lines_is_not_reported() {
    let isolated = Isolated::new("packed-archive-indented").unwrap();
    let line = format!("{}value = 1;\n", " ".repeat(60));
    let mut indented = line.repeat(5).into_bytes();
    indented.push(b'\n');
    indented.extend(line.repeat(12).into_bytes());
    let mut spaced = b"module.exports = 1;\n".to_vec();
    spaced.extend([b'\n'; 20]);
    spaced.extend(&padded()[20..]);
    let (issues, path) = audited(&isolated, &archive_of(&[("indented.js", indented), ("spaced.js", spaced)]), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(named_first(&issues[0], &path.join("spaced.js")));
}
