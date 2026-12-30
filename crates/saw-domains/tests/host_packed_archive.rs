//! Reading padded, clean and staircase-formatted modules packed in an application's archive or kept
//! in an editor's extensions.

use std::path::Path;

use saw_domains::host::app_bundle::check_app_bundles;
use saw_domains::host::app_bundle::module_tail::abruptly_padded_line;
use saw_domains::host::app_bundle::roots::BundleBases;
use saw_domains::host::models::ids_of;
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
    let (mut entries, mut data): (Vec<String>, Vec<u8>) = (Vec::new(), Vec::new());
    for (name, bytes) in modules {
        entries.push(format!("\"{name}\":{{\"size\":{},\"offset\":\"{}\"}}", bytes.len(), data.len()));
        data.extend(bytes);
    }
    let index = format!("{{\"files\":{{{}}}}}", entries.join(","));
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
