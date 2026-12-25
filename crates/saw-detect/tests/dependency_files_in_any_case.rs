//! The lockfile readers know each manifest and lockfile by its name in any letter case.

mod support {
    pub mod memory_folder;
}

use saw_detect::dependencies::resolvers::{NpmResolver, RESOLVERS, Resolver, unaudited_manifests};
use saw_detect::matchers::{FilePath, Target};
use saw_utils::encodings::surrogate_text::SurrogateText;
use support::memory_folder::{Folder, folder};

/// List each package every reader finds in a folder, as its ecosystem, name, version and path.
fn resolved(folder: &Folder) -> Vec<(String, String, String, String)> {
    let text = |text: &SurrogateText| text.as_str().unwrap_or("<surrogates>").to_string();
    let mut found: Vec<_> = RESOLVERS
        .iter()
        .flat_map(|resolver| resolver.resolve(folder).expect("no error").dependencies)
        .map(|dependency| (dependency.purl.ecosystem.clone(), text(&dependency.purl.name), text(&dependency.purl.version), dependency.source_path.shown().to_string()))
        .collect();
    found.sort();
    found
}

fn entry(ecosystem: &str, name: &str, version: &str, path: &str) -> (String, String, String, String) {
    (ecosystem.to_string(), name.to_string(), version.to_string(), path.to_string())
}

#[test]
fn each_reader_reads_its_files_in_other_capitals() {
    let files = folder(&[
        ("a/Package.json", r#"{"dependencies": {"pkg-a": "1.2.3"}}"#),
        ("b/YARN.lock", "\"pkg-b@^1.0.0\":\n  version \"1.0.1\"\n"),
        ("c/Requirements-Dev.TXT", "pkg-c==1.0\n"),
        ("d/Go.Sum", "example.com/d v1.2.3/go.mod h1:x=\n"),
        ("e/GO.MOD", "module x\nrequire example.com/e v1.4.0\n"),
        ("f/gemfile.lock", "  specs:\n    pkg-f (1.13.6)\n"),
        ("g/POM.xml", "<dependency><groupId>org.g</groupId><artifactId>pkg-g</artifactId><version>4.0</version></dependency>"),
        ("h/Gradle.Lockfile", "org.h:pkg-h:2.0=compileClasspath\n"),
        ("i/Gradle/Dependency-Locks/compile.LOCKFILE", "org.i:pkg-i:3.0\n"),
        ("j/Pubspec.LOCK", "packages:\n  pkg_j:\n    source: hosted\n    version: \"5.0.0\"\n"),
    ]);
    assert_eq!(
        resolved(&files),
        [
            entry("gem", "pkg-f", "1.13.6", "f/gemfile.lock"),
            entry("golang", "example.com/d", "1.2.3", "d/Go.Sum"),
            entry("golang", "example.com/e", "1.4.0", "e/GO.MOD"),
            entry("maven", "org.g:pkg-g", "4.0", "g/POM.xml"),
            entry("maven", "org.h:pkg-h", "2.0", "h/Gradle.Lockfile"),
            entry("maven", "org.i:pkg-i", "3.0", "i/Gradle/Dependency-Locks/compile.LOCKFILE"),
            entry("npm", "pkg-a", "1.2.3", "a/Package.json"),
            entry("npm", "pkg-b", "1.0.1", "b/YARN.lock"),
            entry("pub", "pkg_j", "5.0.0", "j/Pubspec.LOCK"),
            entry("pypi", "pkg-c", "1.0", "c/Requirements-Dev.TXT"),
        ]
    );
}

#[test]
fn each_lockfile_in_other_capitals_is_read_and_named_when_it_does_not_parse() {
    let broken = [
        ("npm", "PACKAGE-LOCK.JSON", "{"),
        ("npm", "Npm-Shrinkwrap.json", "{"),
        ("npm", "PNPM-Lock.yaml", "packages: ["),
        ("pypi", "pipfile.lock", "[]"),
        ("pypi", "UV.lock", "package = ["),
        ("pypi", "Poetry.LOCK", "package = ["),
        ("cargo", "cargo.lock", "<<<<<<< ours\n"),
        ("composer", "Composer.Lock", ""),
        ("nuget", "Packages.Lock.Json", "{"),
    ];
    for (ecosystem, path, text) in broken {
        let files = folder(&[(path, text)]);
        let read: Vec<_> = RESOLVERS.iter().map(|resolver| (resolver.ecosystem(), resolver.resolve(&files).expect("no error").not_parsed)).filter(|(_, paths)| !paths.is_empty()).collect();
        assert_eq!(read, [(ecosystem, vec![FilePath::of_text(path)])], "{path}");
        assert!(RESOLVERS.iter().any(|resolver| resolver.ecosystem() == ecosystem && resolver.is_lockfile("", path)), "{path}");
    }
    let lock = "packages:\n  /pkg-n@1.0.0:\n    bundledDependencies: [x]\n";
    assert_eq!(NpmResolver.bundled(&folder(&[("Pnpm-Lock.YAML", lock)])).expect("no error").len(), 1);
}

/// Name the manifests of a folder that give no exact version.
fn unaudited(files: &[(&str, &str)]) -> Vec<String> {
    let folder = folder(files);
    let named = |resolver: &&dyn Resolver| unaudited_manifests(&folder, &folder.files(), *resolver, &resolver.resolve(&folder).unwrap()).unwrap();
    RESOLVERS.iter().flat_map(named).map(|manifest| manifest.path).collect()
}

#[test]
fn a_manifest_in_other_capitals_is_named_until_a_lockfile_in_other_capitals_gives_its_versions() {
    let range = r#"{"name": "app", "dependencies": {"left-pad": "^1.3.0"}}"#;
    let lock = r#"{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}"#;
    assert_eq!(unaudited(&[("app/PACKAGE.JSON", range), ("py/Requirements.Txt", "django>=2\n"), ("cs/App.CSPROJ", "")]), ["app/PACKAGE.JSON", "py/Requirements.Txt", "cs/App.CSPROJ"]);
    assert!(unaudited(&[("app/PACKAGE.JSON", range), ("app/Package-Lock.json", lock)]).is_empty());
}

#[test]
fn the_files_are_told_by_their_whole_names() {
    let files = folder(&[("package.json.bak", r#"{"dependencies": {"pkg-a": "1.2.3"}}"#), ("old-Cargo.lock", "[[package]]\nname = \"pkg-g\"\nversion = \"0.1.0\"\n")]);
    assert_eq!(resolved(&files), []);
}
