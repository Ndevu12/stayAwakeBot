//! Tests for the lockfile readers, run over folders held in memory.

use std::path::Path;
use std::collections::BTreeMap;

use saw_detect::dependencies::ecosystems::canonical_ecosystem;
use saw_detect::dependencies::resolvers::{LockfileError, NpmResolver, RESOLVERS, Resolver, normalized_pypi_name, read_whole, unaudited_manifests};
use saw_detect::matchers::{FilePath, Target};
use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::git_history::{HistoryNote, HistoryView};
use saw_detect::matchers::symlink::Links;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// A folder held in memory: each file's bytes.
struct Folder(BTreeMap<String, Vec<u8>>);

impl Target for Folder {
    fn files(&self) -> Vec<FilePath> {
        self.0.keys().map(|path| FilePath::of_text(path.as_str())).collect()
    }

    fn read_text(&self, path: &FilePath) -> Option<String> {
        self.0.get(path.shown()).map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    }

    fn source_windows(&self, _path: &FilePath) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn read_bytes(&self, path: &FilePath, limit: Option<usize>) -> Option<Vec<u8>> {
        self.0.get(path.shown()).map(|bytes| bytes[..limit.unwrap_or(bytes.len()).min(bytes.len())].to_vec())
    }

    fn scan_build_outputs(&self) -> bool {
        false
    }

    fn links(&self) -> Links {
        Links::RootUnresolved
    }

    fn git_exec_surface(&self) -> Option<GitExecView<'_>> {
        None
    }

    fn record_unread(&self, _why: String) {}

    fn git_history(&self) -> Option<HistoryView<'_>> {
        None
    }

    fn record_history_note(&self, _note: HistoryNote) {}

    fn installed_place(&self) -> Option<&saw_detect::dependencies::installed::ScanPlace> {
        None
    }

    fn deep_scan(&self) -> bool {
        false
    }

    fn dependency_advisories(&self) -> bool {
        false
    }

    fn external_audit(&self) -> bool {
        false
    }

    fn names_one_file(&self) -> bool {
        false
    }

    fn root_folder(&self) -> Option<&Path> {
        None
    }

    fn record_coverage_note(&self, _note: String) {}
}

fn folder(files: &[(&str, &str)]) -> Folder {
    Folder(files.iter().map(|(path, text)| (path.to_string(), text.as_bytes().to_vec())).collect())
}

/// Read a folder with every reader. Returns each package as ecosystem, name, version and path.
fn resolved(folder: &Folder) -> Vec<(String, String, String, String)> {
    let text = |text: &SurrogateText| text.as_str().unwrap_or("<surrogates>").to_string();
    RESOLVERS
        .iter()
        .flat_map(|resolver| resolver.resolve(folder).expect("no error").dependencies)
        .map(|dependency| (dependency.purl.ecosystem.clone(), text(&dependency.purl.name), text(&dependency.purl.version), dependency.source_path.shown().to_string()))
        .collect()
}

fn entry(ecosystem: &str, name: &str, version: &str, path: &str) -> (String, String, String, String) {
    (ecosystem.to_string(), name.to_string(), version.to_string(), path.to_string())
}

#[test]
fn the_readers_run_in_mains_order() {
    let ecosystems: Vec<&str> = RESOLVERS.iter().map(|resolver| resolver.ecosystem()).collect();
    assert_eq!(ecosystems, ["npm", "pypi", "cargo", "golang", "gem", "composer", "nuget", "maven", "pub"]);
}

#[test]
fn each_reader_reads_its_lockfile_as_main_does() {
    let files = folder(&[
        ("package.json", r#"{"dependencies": {"pkg-a": "1.2.3", "pkg-b": "^1.0.0"}}"#),
        ("package-lock.json", r#"{"packages": {"node_modules/x/node_modules/pkg-c": {"version": "2.0.0"}}}"#),
        ("requirements.txt", "Pkg_D.E == 1.0 ; python_version < '3'\npkg-f>=1\n"),
        ("Cargo.lock", "[[package]]\nname = \"pkg-g\"\nversion = \"0.1.0\"\n"),
        ("go.sum", "example.com/h v1.2.3/go.mod h1:x=\n"),
        ("Gemfile.lock", "  specs:\n    pkg-i (1.13.6-x86_64-linux)\n"),
        ("composer.lock", r#"{"packages": [{"name": "v/pkg-j", "version": "v1.0.0"}]}"#),
        ("packages.lock.json", r#"{"dependencies": {"net8.0": {"Pkg.K": {"resolved": "3.0.0"}}}}"#),
        ("pom.xml", "<dependency><groupId>org.l</groupId><artifactId>pkg-l</artifactId><version>4.0</version></dependency>"),
        ("pubspec.lock", "packages:\n  pkg_m:\n    source: hosted\n    version: \"5.0.0\"\n"),
    ]);
    assert_eq!(
        resolved(&files),
        [
            entry("npm", "pkg-c", "2.0.0", "package-lock.json"),
            entry("npm", "pkg-a", "1.2.3", "package.json"),
            entry("pypi", "pkg-d-e", "1.0", "requirements.txt"),
            entry("cargo", "pkg-g", "0.1.0", "Cargo.lock"),
            entry("golang", "example.com/h", "1.2.3", "go.sum"),
            entry("gem", "pkg-i", "1.13.6", "Gemfile.lock"),
            entry("composer", "v/pkg-j", "1.0.0", "composer.lock"),
            entry("nuget", "Pkg.K", "3.0.0", "packages.lock.json"),
            entry("maven", "org.l:pkg-l", "4.0", "pom.xml"),
            entry("pub", "pkg_m", "5.0.0", "pubspec.lock"),
        ]
    );
}

#[test]
fn a_section_main_cannot_iterate_raises_its_type_error() {
    let composer = folder(&[("composer.lock", r#"{"packages": 7}"#)]);
    let error = RESOLVERS[5].resolve(&composer).expect_err("main raises");
    assert_eq!(error.path, FilePath::of_text("composer.lock"));
    assert_eq!(error.error, LockfileError::NotIterable("int"));
    assert_eq!(error.to_string(), "composer.lock: 'int' object is not iterable");
    let cargo = folder(&[("Cargo.lock", "package = 07:32:00\n")]);
    assert_eq!(RESOLVERS[2].resolve(&cargo).expect_err("main raises").error.to_string(), "'datetime.time' object is not iterable");
}

#[test]
fn a_lockfile_that_does_not_parse_is_named_and_the_others_are_read() {
    let broken = [("npm", "web/package-lock.json", "{"), ("npm", "pnpm-lock.yaml", "packages: ["), ("pypi", "Pipfile.lock", "[]"), ("pypi", "uv.lock", "package = ["),
                  ("cargo", "Cargo.lock", "<<<<<<< ours\n"), ("composer", "composer.lock", ""), ("nuget", "packages.lock.json", "{")];
    for (ecosystem, path, text) in broken {
        let good = ("package-lock.json", r#"{"packages": {"node_modules/pkg-a": {"version": "1.0.0"}}}"#);
        let files = folder(&[(path, text), good]);
        let read: Vec<_> = RESOLVERS.iter().map(|resolver| (resolver.ecosystem(), resolver.resolve(&files).expect("no error").not_parsed)).filter(|(_, paths)| !paths.is_empty()).collect();
        assert_eq!(read, [(ecosystem, vec![FilePath::of_text(path)])]);
        assert_eq!(resolved(&files), [entry("npm", "pkg-a", "1.0.0", "package-lock.json")], "{path}");
    }
}

#[test]
fn a_lockfile_that_lists_nothing_is_read() {
    let empty = [("package-lock.json", "{}"), ("pnpm-lock.yaml", ""), ("Pipfile.lock", "{}"), ("Cargo.lock", ""), ("packages.lock.json", r#"{"version": 1}"#), ("yarn.lock", "")];
    let files = folder(&empty);
    assert!(RESOLVERS.iter().all(|resolver| resolver.resolve(&files).expect("no error").not_parsed.is_empty()));
}

#[test]
fn pnpm_lockfiles_name_what_each_package_bundles() {
    let lock = "packages:\n  /pkg-n@1.0.0:\n    bundledDependencies: [x, y]\n  alias@npm:pkg-o@2.0.0:\n    bundledDependencies: [z]\n";
    let bundled = NpmResolver.bundled(&folder(&[("pnpm-lock.yaml", lock)])).expect("no error");
    assert_eq!(bundled.len(), 1);
    let names: Vec<String> = bundled[0].1.iter().map(|((name, _), _)| name.as_str().unwrap_or_default().to_string()).collect();
    assert_eq!(names, ["pkg-n", "pkg-o"]);
}

#[test]
fn bundled_names_that_arrive_in_two_orders_name_the_same_packages() {
    let in_one_order = "packages:\n  /pkg-n@1.0.0:\n    bundledDependencies: [x, y, z]\n";
    let in_another = "packages:\n  /pkg-n@1.0.0:\n    bundledDependencies: [z, x]\n  pkg-n@1.0.0:\n    bundledDependencies: [y, x, z]\n";
    let names = |lock: &str| -> Vec<String> {
        let bundled = NpmResolver.bundled(&folder(&[("pnpm-lock.yaml", lock)])).expect("no error");
        let [(_, packages)] = bundled.as_slice() else { panic!("one lockfile") };
        let [(_, names)] = packages.as_slice() else { panic!("one package") };
        names.iter().map(|name| name.as_str().unwrap_or_default().to_string()).collect()
    };
    let (first, second) = (names(in_one_order), names(in_another));
    assert_ne!(first, second, "the names keep the order they were read in");
    let as_set = |names: &[String]| names.iter().cloned().collect::<std::collections::BTreeSet<String>>();
    assert_eq!(as_set(&first), as_set(&second));
    for name in ["x", "y", "z", "w"] {
        assert_eq!(first.iter().any(|held| held == name), second.iter().any(|held| held == name), "{name}");
    }
}

#[test]
fn names_versions_and_text_are_read_as_main_reads_them() {
    assert_eq!(normalized_pypi_name(&SurrogateText::Text(" Flask__Foo.-Bar ".to_string())), SurrogateText::Text("flask-foo-bar".to_string()));
    let canonical = |name: &str| canonical_ecosystem(&SurrogateText::Text(name.to_string()));
    assert_eq!(canonical("crates.io"), SurrogateText::Text("cargo".to_string()));
    assert_eq!(canonical("PyPI:extra"), SurrogateText::Text("pypi".to_string()));
    assert_eq!(canonical("Alpine:v3.16"), SurrogateText::Text("alpine".to_string()));
    let surrogate = SurrogateText::CodePoints(vec![0x50, 0xD800, 0x3A, 0x41]);
    assert_eq!(canonical_ecosystem(&surrogate), SurrogateText::CodePoints(vec![0x70, 0xD800]));
    let broken = Folder([("x".to_string(), b"a\xffb".to_vec())].into_iter().collect());
    assert_eq!(read_whole(&broken, &FilePath::of_text("x")), "a\u{fffd}b");
}

/// Name the manifests of a folder that give no exact version, one that was not read with a `?` after it.
fn unaudited(files: &[(&str, &str)]) -> Vec<String> {
    let folder = folder(files);
    let named = |resolver: &&dyn Resolver| unaudited_manifests(&folder, &folder.files(), *resolver, &resolver.resolve(&folder).unwrap()).unwrap();
    RESOLVERS.iter().flat_map(named).map(|manifest| if manifest.was_read { manifest.path } else { format!("{}?", manifest.path) }).collect()
}

const RANGE: &str = r#"{"name": "app", "dependencies": {"left-pad": "^1.3.0"}}"#;
const LOCK: &str = r#"{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}"#;

#[test]
fn each_manifest_without_an_exact_version_is_named_beside_one_that_has_a_lockfile() {
    assert_eq!(unaudited(&[("app/package.json", RANGE), ("web/package.json", RANGE), ("web/package-lock.json", LOCK)]), ["app/package.json"]);
    assert_eq!(unaudited(&[("package.json", RANGE), ("packages/a/package.json", RANGE)]), ["package.json", "packages/a/package.json"]);
}

#[test]
fn a_lockfile_above_covers_a_manifest_when_it_lists_what_the_manifest_asks_for() {
    let other = r#"{"dependencies": {"react": "^18.0.0"}}"#;
    let sibling = r#"{"name": "@acme/web", "dependencies": {"app": "^1.0.0", "left-pad": "~1.3.0", "@acme/tools": "workspace:*"}}"#;
    let listed = [("package.json", "{}"), ("package-lock.json", LOCK), ("packages/app/package.json", RANGE), ("packages/web/package.json", sibling)];
    assert!(unaudited(&listed).is_empty());
    assert_eq!(unaudited(&[listed.as_slice(), &[("site/package.json", other)]].concat()), ["site/package.json"]);
    assert!(unaudited(&[("package-lock.json", "{"), ("packages/app/package.json", RANGE)]).is_empty(), "the lockfile that does not parse has a note of its own");
}

#[test]
fn a_manifest_that_asks_for_nothing_or_pins_everything_is_not_named() {
    let pinned = r#"{"dependencies": {"left-pad": "1.3.0", "here": "file:../here"}}"#;
    let files = [("package.json", "{}"), ("b/package.json", pinned), ("go.mod", "module x\nrequire example.test/y v1.2.0\n"), ("pyproject.toml", "[tool.ruff]\nline-length = 100\n")];
    assert!(unaudited(&files).is_empty(), "{:?}", unaudited(&files));
    assert_eq!(unaudited(&[("package.json", r#"{"dependencies": {"left-pad": "1.3.0", "pad": "npm:right-pad@^1"}}"#)]), ["package.json"]);
}

#[test]
fn python_manifests_are_covered_by_the_requirements_that_pin_what_they_ask_for() {
    let project = "[project]\nname = 'x'\ndependencies = ['Django[bcrypt] >= 2.0', 'my_lib']\n";
    assert_eq!(unaudited(&[("requirements.txt", "django>=2.0,<2.1\n")]), ["requirements.txt"]);
    assert_eq!(unaudited(&[("requirements.txt", "django==2.0\n"), ("pyproject.toml", project)]), ["pyproject.toml"]);
    assert!(unaudited(&[("requirements.txt", "django==2.0\nmy-lib == 1.0\n-e .\n./here\n"), ("pyproject.toml", project), ("setup.py", "")]).is_empty());
    assert!(unaudited(&[("uv.lock", "[[package]]\nname = 'django'\nversion = '2.0'\n"), ("pyproject.toml", project)]).is_empty());
    let poetry = "[tool.poetry.dependencies]\npython = '^3.9'\n[tool.poetry.group.dev.dependencies]\npytest = '^8'\n";
    assert_eq!(unaudited(&[("pyproject.toml", poetry), ("a/setup.py", "")]), ["a/setup.py?", "pyproject.toml"]);
}

#[test]
fn a_requirement_with_its_hashes_on_the_next_lines_is_a_pin() {
    let hashed = "jinja2==2.4.1 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\nurllib3==1.24\\\n    --hash=sha256:cc\n";
    let folder = folder(&[("requirements.txt", hashed)]);
    assert_eq!(resolved(&folder), [entry("pypi", "jinja2", "2.4.1", "requirements.txt"), entry("pypi", "urllib3", "1.24", "requirements.txt")]);
    assert!(unaudited(&[("requirements.txt", hashed)]).is_empty());
}

#[test]
fn a_pom_is_covered_by_the_versions_the_pom_above_it_gives() {
    let dependency = |version: &str| format!("<project><dependency><groupId>g</groupId><artifactId>a</artifactId>{version}</dependency></project>");
    let (without, with) = (dependency(""), dependency("<version>1.0</version>"));
    assert_eq!(unaudited(&[("a/pom.xml", &without), ("b/pom.xml", &with)]), ["a/pom.xml"]);
    assert!(unaudited(&[("pom.xml", &with), ("a/pom.xml", &without), ("c/pom.xml", &dependency("<version>${project.version}</version>"))]).is_empty());
}

#[test]
fn a_project_whose_manifest_is_not_read_is_marked_so_and_vendored_ones_are_left_out() {
    let files = [("vendor/go.mod", ""), ("src/App.csproj", ""), ("packages/x/X.csproj", ""), ("Cargo.toml", ""), ("lib/Cargo.toml", ""), ("fixtures/package.json", RANGE)];
    assert_eq!(unaudited(&files), ["Cargo.toml?", "lib/Cargo.toml?", "src/App.csproj?"]);
    assert_eq!(unaudited(&[("Cargo.toml", ""), ("Cargo.lock", "[[package]]\nname = 'x'\nversion = '1.0.0'\n"), ("lib/Cargo.toml", "")]), Vec::<String>::new());
}
