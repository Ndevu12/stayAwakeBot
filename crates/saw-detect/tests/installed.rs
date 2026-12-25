//! The installed-package reading: npm and Python trees, RECORD checks and the source walk.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;

use saw_detect::dependencies::installed::layout::{InstalledDirName, in_kept_copies, installed_trees, package_dirs};
use saw_detect::dependencies::installed::{InstalledTree, NpmInstalledTree, PythonInstalledTree, ScanPlace, every_installed_tree};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn text(value: &str) -> SurrogateText {
    SurrogateText::Text(value.to_string())
}

fn place_of(isolated: &Isolated) -> ScanPlace {
    let root = isolated.root().join("app");
    ScanPlace::new(root.clone(), root, BTreeSet::from(["node_modules".to_string()]))
}

#[test]
fn an_npm_tree_reads_each_package_with_its_hooks_and_entries() {
    let isolated = Isolated::new("installed-npm").expect("sandbox");
    let manifest = br#"{"name": "left-pad", "version": "1.0.0", "main": "lib/main", "bin": {"a": "../../out", "b": "b.cjs"},
        "scripts": {"test": "x", "postinstall": "node build.js", "install": 5}}"#;
    isolated.file("app/node_modules/left-pad/package.json", manifest).expect("manifest");
    isolated.file("app/node_modules/@scope/thing/package.json", br#"{"name": "@scope/thing"}"#).expect("scoped");
    isolated.file("app/node_modules/broken/package.json", b"{").expect("broken");
    let place = place_of(&isolated);
    let found = NpmInstalledTree.read(&place).expect("read");
    let names: Vec<SurrogateText> = found.iter().map(|package| package.name.clone()).collect();
    assert_eq!(names, vec![text("@scope/thing"), text("left-pad")]);
    let left_pad = &found[1];
    assert_eq!(left_pad.path, text("node_modules/left-pad/package.json"));
    assert_eq!(left_pad.hooks, Some(vec![("postinstall", text("node build.js"))]));
    assert_eq!(left_pad.entries, vec![text("node_modules/left-pad/lib/main.js"), text("node_modules/left-pad/b.cjs")]);
    assert_eq!(NpmInstalledTree.install_folder(&text("web/node_modules/x/node_modules/y/package.json")), text("web"));
}

#[test]
fn a_python_tree_names_each_file_changed_since_its_install() {
    let isolated = Isolated::new("installed-python").expect("sandbox");
    let site = "app/venv/lib/site-packages";
    isolated.file(&format!("{site}/pkg/ok.py"), b"ok").expect("file");
    isolated.file(&format!("{site}/pkg/changed.py"), b"changed").expect("file");
    isolated.file(&format!("{site}/Pkg-1.0.dist-info/METADATA"), b"Name: Pkg\nVersion: 1.0\n\nName: body\n").expect("metadata");
    let record = "pkg/ok.py,sha256=Jok2eyBcFs4y7UIAlCuLix4mLfxw2byfvHfElpmk8d8,2\npkg/changed.py,sha256=Jok2eyBcFs4y7UIAlCuLix4mLfxw2byfvHfElpmk8d8,2\n";
    isolated.file(&format!("{site}/Pkg-1.0.dist-info/RECORD"), record.as_bytes()).expect("record");
    let place = place_of(&isolated);
    let trees = every_installed_tree(Box::new(|name: &str| name.to_lowercase()));
    let python = &trees[1];
    let read = python.read(&place).expect("read");
    assert_eq!((read[0].name.clone(), read[0].version.clone()), (text("pkg"), Some(text("1.0"))));
    let tampered = python.tampered(&place).expect("tampered");
    assert_eq!(tampered.iter().map(|file| (file.package.clone(), file.path.clone())).collect::<Vec<_>>(), vec![(text("pkg@1.0"), text(&format!("{site}/pkg/changed.py")[4..]))]);
}

/// A RECORD's bytes, read until a set place where every read after fails.
struct FailingReader {
    bytes: Vec<u8>,
    at: usize,
    fails_at: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.fails_at {
            return Err(io::Error::other("read failed"));
        }
        let count = buffer.len().min(self.fails_at - self.at).min(self.bytes.len() - self.at);
        buffer[..count].copy_from_slice(&self.bytes[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

#[test]
fn a_record_whose_read_fails_partway_checks_the_lines_read_before_it_and_moves_on() {
    let isolated = Isolated::new("installed-cut-record").expect("sandbox");
    let site = "app/venv/lib/site-packages";
    for name in ["a", "b", "c", "d"] {
        isolated.file(&format!("{site}/pkg/{name}.py"), b"changed").expect("file");
    }
    let digest = "sha256=Jok2eyBcFs4y7UIAlCuLix4mLfxw2byfvHfElpmk8d8";
    let cut = format!("pkg/a.py,{digest},2\npkg/b.py,{digest},2\r\npkg/c.py,{digest},2\n");
    isolated.file(&format!("{site}/cut-1.dist-info/RECORD"), cut.as_bytes()).expect("cut record");
    isolated.file(&format!("{site}/next-1.dist-info/RECORD"), format!("pkg/d.py,{digest},2\n").as_bytes()).expect("next record");
    let fails_at = cut.find("\r\n").expect("line end") + 1;
    let opener = move |path: &Path| -> Option<Box<dyn Read>> {
        let bytes = std::fs::read(path).ok()?;
        let fails_at = if path.parent()?.ends_with("cut-1.dist-info") { fails_at } else { bytes.len() + 1 };
        Some(Box::new(FailingReader { bytes, at: 0, fails_at }))
    };
    let python = PythonInstalledTree::new(Box::new(|name: &str| name.to_string())).with_record_opener(Box::new(opener));
    let tampered = python.tampered(&place_of(&isolated)).expect("tampered");
    let changed: Vec<SurrogateText> = tampered.iter().map(|file| file.path.clone()).collect();
    assert_eq!(changed, vec![text("venv/lib/site-packages/pkg/a.py"), text("venv/lib/site-packages/pkg/d.py")]);
}

#[test]
fn the_source_walk_stops_at_its_cap_only_when_it_gets_there() {
    let isolated = Isolated::new("installed-sources").expect("sandbox");
    isolated.file("app/node_modules/many/package.json", br#"{"name": "many"}"#).expect("manifest");
    for index in 0..2001 {
        isolated.file(&format!("app/node_modules/many/lib/f{index}.js"), b"x").expect("source");
    }
    let place = place_of(&isolated);
    let tree = NpmInstalledTree;
    let package = tree.read(&place).expect("read").remove(0);
    let mut truncated = false;
    assert_eq!(tree.source_files(&place, &package, &mut truncated).take(5).count(), 5);
    assert!(!truncated);
    let mut truncated = false;
    assert_eq!(tree.source_files(&place, &package, &mut truncated).count(), 2000);
    assert!(truncated);
}

#[test]
fn layouts_are_found_deepest_first_and_kept_copies_are_skipped() {
    let isolated = Isolated::new("installed-layout").expect("sandbox");
    isolated.file("app/node_modules/a/package.json", b"{}").expect("top");
    isolated.file("app/web/node_modules/b/package.json", b"{}").expect("nested");
    isolated.file("app/.saw/rollback/node_modules/c/package.json", b"{}").expect("kept");
    let trees = installed_trees(&isolated.root().join("app"), None, InstalledDirName::AsNpmWritesIt);
    assert_eq!(trees, vec![isolated.root().join("app/web/node_modules"), isolated.root().join("app/node_modules")]);
    assert_eq!(package_dirs(&trees[1], 0), vec![isolated.root().join("app/node_modules/a")]);
    assert!(in_kept_copies(std::path::Path::new("/opt/x/.saw/rollback/y")) && !in_kept_copies(std::path::Path::new("/opt/x/.saw/y")));
}

#[test]
fn a_tree_in_other_capitals_is_found_only_when_any_case_is_asked() {
    let isolated = Isolated::new("installed-capitals").expect("sandbox");
    isolated.file("app/Node_Modules/a/package.json", b"{}").expect("top");
    isolated.file("app/Node_Modules/a/NODE_MODULES/b/package.json", b"{}").expect("nested");
    isolated.file("app/Node_Modules/c/node_modules/d/package.json", b"{}").expect("inside");
    let app = isolated.root().join("app");
    let walked = |named| installed_trees(&app, None, named).into_iter().map(|tree| tree.strip_prefix(&app).unwrap().to_path_buf()).collect::<Vec<_>>();
    assert_eq!(walked(InstalledDirName::AsNpmWritesIt), vec![Path::new("Node_Modules/c/node_modules").to_path_buf()]);
    assert_eq!(walked(InstalledDirName::InAnyCase), vec![Path::new("Node_Modules").to_path_buf()]);
    let packages: Vec<_> = package_dirs(&app.join("Node_Modules"), 0).into_iter().map(|package| package.strip_prefix(&app).unwrap().to_path_buf()).collect();
    let expected: Vec<_> = ["Node_Modules/a", "Node_Modules/a/NODE_MODULES/b", "Node_Modules/c", "Node_Modules/c/node_modules/d"].into_iter().map(|path| Path::new(path).to_path_buf()).collect();
    assert_eq!(packages, expected);
}
