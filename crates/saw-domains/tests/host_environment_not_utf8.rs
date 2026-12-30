//! The host checks read each environment variable in the operating system's form: a value that is
//! not UTF-8 is read as main's `os.environ` reads it, never passed over as unset.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::baseline::BaselineStore;
use saw_domains::host::autorun::provenance::{classify_path, PathClass};
use saw_domains::host::autorun::windows::{startup_folders, tasks_folder};
use saw_domains::host::credentials::helpers::github_helpers;
use saw_domains::host::credentials::stores::detect_cached_credential;
use saw_domains::host::credentials::{CredentialHost, HostSystem};
use saw_domains::host::host_artifacts::{check_host_artifacts, global_folders, ArtifactJudges, FolderScan, HostFacts};
use saw_domains::host::mechanism::git_config::{git_config_predicate, global_git_config_paths, GlobalSettingsListing};
use saw_domains::host::mechanism::shell_profile::shell_startup_locations;
use saw_git::{Folders, Git};
use saw_platform::credential_stores::{CredentialStoreQuestions, StoreAnswer};
use saw_platform::env::Environment;
use saw_platform::files::LocalDisk;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const EVIL_HELPER: &[u8] = b"[credential]\n\thelper = !evil-helper\n";

/// Stores that give no answer: these tests read settings and files only.
struct NoStores;

impl CredentialStoreQuestions for NoStores {
    fn keychain_exit(&self, _args: &[&str]) -> Option<Option<i32>> {
        None
    }

    fn session_bus(&self, _args: &[&str]) -> Option<StoreAnswer> {
        None
    }

    fn credential_manager_targets(&self) -> Option<StoreAnswer> {
        None
    }

    fn file_mentions(&self, _path: &Path, _text: &str, _windows: bool) -> Option<Option<i32>> {
        None
    }

    fn process_command_name(&self, _pid: &str) -> Option<Vec<u8>> {
        None
    }
}

/// Judges that hold nothing and scan every folder clean.
struct NoJudges;

impl ArtifactJudges for NoJudges {
    fn held_by_us(&self, _location: &Path) -> bool {
        false
    }
    fn holds_a_kit(&self, _folder: &Path) -> io::Result<bool> {
        Ok(false)
    }
    fn held_aside(&self, _location: &Path) -> io::Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
    fn being_removed(&self, _location: &Path) -> io::Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
    fn scan_folder(&self, _folder: &Path) -> Result<FolderScan, String> {
        Ok(FolderScan { files: 1, scanned_clean: true, ..FolderScan::default() })
    }
}

/// Spell a value that is not UTF-8. Takes its bytes. Returns it.
fn not_utf8(bytes: &[u8]) -> OsString {
    OsString::from_vec(bytes.to_vec())
}

/// Name a path below the sandbox whose last part is not UTF-8. Takes the sandbox and the part.
/// Returns the path.
fn path_not_utf8(isolated: &Isolated, part: &[u8]) -> PathBuf {
    let mut bytes = isolated.root().as_os_str().as_bytes().to_vec();
    bytes.push(b'/');
    bytes.extend_from_slice(part);
    PathBuf::from(OsString::from_vec(bytes))
}

/// Write a file, its folders made. Takes the path and the content. Returns the path.
fn written(path: PathBuf, content: &[u8]) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, content).unwrap();
    path
}

/// The sandbox's own variables, with some added. Takes the sandbox and the added variables. Returns
/// them in the operating system's form.
fn variables_with(isolated: &Isolated, added: &[(&str, OsString)]) -> BTreeMap<OsString, OsString> {
    let mut variables = isolated.sandbox().env().os_variables().clone();
    for (name, value) in added {
        variables.insert(OsString::from(name), value.clone());
    }
    variables
}

/// Ask the credential check a question in an environment, git run with the same environment.
/// Takes the sandbox, the variables and the question. Returns the answer.
fn with_host<T>(isolated: &Isolated, variables: BTreeMap<OsString, OsString>, question: impl FnOnce(&CredentialHost) -> T) -> T {
    let env = Environment::from_os_variables(variables.clone());
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, variables);
    let host = CredentialHost { env: &env, system: HostSystem::Linux, stores: &NoStores, git: &git, seeded_repositories: Vec::new() };
    question(&host)
}

/// The helpers git sets up for github.com outside any repository, and whether their reach is
/// unknown. Takes the sandbox and the variables. Returns them, or none when the settings were not read.
fn operator_reach(isolated: &Isolated, variables: BTreeMap<OsString, OsString>) -> Option<(Vec<String>, bool)> {
    with_host(isolated, variables, |host| github_helpers(host, false))
        .and_then(|places| places.into_iter().next())
        .map(|(helpers, unknown)| (helpers.into_iter().map(|(_, value)| value).collect(), unknown))
}

fn has_git(isolated: &Isolated) -> bool {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone()).program.is_some()
}

#[test]
fn a_git_location_variable_that_is_not_utf8_leaves_the_reach_unknown() {
    for name in ["GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_CONFIG"] {
        let isolated = Isolated::new("not-utf8-git-location").unwrap();
        if !has_git(&isolated) {
            return;
        }
        let variables = variables_with(&isolated, &[(name, not_utf8(b"/else\xffwhere"))]);
        let places = with_host(&isolated, variables, |host| github_helpers(host, false)).expect("the operator's settings are read");
        assert!(places.iter().all(|(_, unknown)| *unknown), "{name} that is not UTF-8 was read as unset");
    }
}

#[test]
fn a_settings_count_that_is_not_utf8_leaves_the_settings_unread() {
    let isolated = Isolated::new("not-utf8-config-count").unwrap();
    if !has_git(&isolated) {
        return;
    }
    let variables = variables_with(&isolated, &[("GIT_CONFIG_COUNT", not_utf8(b"1\xff"))]);
    assert_eq!(operator_reach(&isolated, variables), None);
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_helper_set_in_the_environment_with_bytes_that_are_not_utf8_leaves_the_reach_unknown() {
    let isolated = Isolated::new("not-utf8-config-parameters").unwrap();
    if !has_git(&isolated) {
        return;
    }
    let parameters = variables_with(&isolated, &[("GIT_CONFIG_PARAMETERS", not_utf8(b"'credential.helper=!ev\xffil'"))]);
    assert_eq!(operator_reach(&isolated, parameters), Some((Vec::new(), true)));
    let counted = variables_with(
        &isolated,
        &[
            ("GIT_CONFIG_COUNT", OsString::from("1")),
            ("GIT_CONFIG_KEY_0", not_utf8(b"credential.https://\xff@github.com.helper")),
            ("GIT_CONFIG_VALUE_0", not_utf8(b"!ev\xffil")),
        ],
    );
    assert_eq!(operator_reach(&isolated, counted), Some((Vec::new(), true)));
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_global_settings_file_a_variable_names_in_bytes_that_are_not_utf8_is_read() {
    for name in ["GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "HOME"] {
        let isolated = Isolated::new("not-utf8-global-settings").unwrap();
        if !has_git(&isolated) {
            return;
        }
        let named = path_not_utf8(&isolated, b"pl\xffce");
        let file = match name {
            "GIT_CONFIG_GLOBAL" => named.clone(),
            "XDG_CONFIG_HOME" => named.join("git").join("config"),
            _ => named.join(".gitconfig"),
        };
        written(file, EVIL_HELPER);
        let variables = variables_with(&isolated, &[(name, named.into_os_string())]);
        assert_eq!(operator_reach(&isolated, variables), Some((vec!["!evil-helper".to_string()], false)), "{name}");
    }
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn an_include_under_a_home_that_is_not_utf8_is_followed_as_git_follows_it() {
    let isolated = Isolated::new("not-utf8-home-include").unwrap();
    if !has_git(&isolated) {
        return;
    }
    let home = path_not_utf8(&isolated, b"h\xffme");
    written(home.join(".gitconfig"), b"[include]\n\tpath = ~/helpers\n\tpath = ~/absent\n");
    written(home.join("helpers"), b"[credential]\n\thelper = libsecret\n");
    let variables = variables_with(&isolated, &[("HOME", home.into_os_string())]);
    assert_eq!(operator_reach(&isolated, variables), Some((vec!["libsecret".to_string()], false)));
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_keyring_under_a_data_folder_that_is_not_utf8_leaves_the_store_unknown() {
    let isolated = Isolated::new("not-utf8-data-home").unwrap();
    let data = path_not_utf8(&isolated, b"d\xffta");
    written(data.join("keyrings").join("login.keyring"), b"x");
    let variables = variables_with(&isolated, &[("XDG_DATA_HOME", data.into_os_string())]);
    let present = with_host(&isolated, variables, |host| detect_cached_credential(host).map(|(_, present)| present));
    assert_eq!(present, Some(None), "a keyring under an XDG_DATA_HOME that is not UTF-8 was not looked for");
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_global_git_settings_file_named_in_bytes_that_are_not_utf8_is_not_called_absent() {
    let isolated = Isolated::new("not-utf8-git-config-paths").unwrap();
    let chosen = written(path_not_utf8(&isolated, b"gl\xffbal"), b"[core]\n");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("GIT_CONFIG_GLOBAL", chosen.clone().into_os_string())]));
    let paths = global_git_config_paths(&env);
    assert_eq!(paths, [chosen]);
    assert!(git_config_predicate(&paths, || GlobalSettingsListing::Refused).is_some());
    let config = path_not_utf8(&isolated, b"c\xffnfig");
    written(config.join("git").join("config"), b"[core]\n");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("XDG_CONFIG_HOME", config.clone().into_os_string())]));
    let paths = global_git_config_paths(&env);
    assert_eq!(paths[0], config.join("git").join("config"));
    assert!(git_config_predicate(&paths, || GlobalSettingsListing::Refused).is_some());
}

#[test]
fn shell_startup_folders_named_in_bytes_that_are_not_utf8_are_looked_in() {
    let isolated = Isolated::new("not-utf8-shell-places").unwrap();
    let zdot = path_not_utf8(&isolated, b"z\xffdot");
    let config = path_not_utf8(&isolated, b"c\xffnfig");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("ZDOTDIR", zdot.clone().into_os_string()), ("XDG_CONFIG_HOME", config.clone().into_os_string())]));
    let places = shell_startup_locations(&env, false);
    assert!(places.contains(&zdot.join(".zshrc")));
    assert!(places.contains(&config.join("fish").join("config.fish")));
}

fn host_in(isolated: &Isolated, environment: Environment, user_name: Option<SurrogateText>) -> HostFacts {
    HostFacts {
        home: isolated.root().join("home"),
        environment,
        temp_folder: isolated.root().join("tmp"),
        shared_temp_folder: isolated.root().join("shared-tmp"),
        other_shared_temp_folders: Vec::new(),
        posix_install_prefixes: vec![isolated.root().join("usr-local")],
        working_folder: isolated.root().to_path_buf(),
        host_name: Some(SurrogateText::from("box.example")),
        user_name,
        windows: false,
    }
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_login_name_that_is_not_utf8_names_the_archive_the_wave_stages() {
    let isolated = Isolated::new("not-utf8-login-name").unwrap();
    let login = not_utf8(b"d\xffev");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("LOGNAME", login.clone())]));
    let user_name = HostFacts::of_this_host(env.clone(), isolated.root().to_path_buf()).user_name;
    assert_eq!(user_name, Some(os_text(&login)));
    written(isolated.root().join("home").join(OsString::from_vec(b"box$d\xffev.tgz".to_vec())), b"x");
    let found = check_host_artifacts(&host_in(&isolated, env, user_name), &NoJudges, false);
    assert_eq!(found.iter().map(|finding| finding.id.as_str()).collect::<Vec<_>>(), ["host-drop-artifacts"]);
}

#[test]
fn a_node_prefix_named_in_bytes_that_are_not_utf8_is_looked_in() {
    let isolated = Isolated::new("not-utf8-prefix").unwrap();
    let prefix = path_not_utf8(&isolated, b"pr\xffefix");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("PREFIX", prefix.clone().into_os_string())]));
    assert!(global_folders(&host_in(&isolated, env, None)).contains(&prefix.join("lib").join("node")));
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_sideloaded_python_under_a_local_data_folder_that_is_not_utf8_is_found() {
    let isolated = Isolated::new("not-utf8-local-app-data").unwrap();
    let local = path_not_utf8(&isolated, b"l\xffcal");
    written(local.join("Python3127").join("python.exe"), b"x");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("LOCALAPPDATA", local.into_os_string())]));
    let found = check_host_artifacts(&host_in(&isolated, env, None), &NoJudges, false);
    assert_eq!(found.iter().map(|finding| finding.id.as_str()).collect::<Vec<_>>(), ["host-drop-artifacts"]);
}

#[test]
fn windows_folders_named_in_bytes_that_are_not_utf8_are_read() {
    let isolated = Isolated::new("not-utf8-windows-folders").unwrap();
    let app_data = path_not_utf8(&isolated, b"a\xffp");
    let system_root = path_not_utf8(&isolated, b"w\xffn");
    let env = Environment::from_os_variables(variables_with(&isolated, &[("APPDATA", app_data.clone().into_os_string()), ("SystemRoot", system_root.clone().into_os_string())]));
    assert!(startup_folders(&env).contains(&app_data.join("Microsoft/Windows/Start Menu/Programs/Startup")));
    assert_eq!(tasks_folder(&env), Some(system_root.join("System32").join("Tasks")));
}

#[test]
fn a_windows_variable_that_is_not_utf8_is_expanded_before_a_path_is_graded() {
    let isolated = Isolated::new("not-utf8-windows-variable").unwrap();
    let env = Environment::from_os_variables(variables_with(&isolated, &[("APPDATA", not_utf8(b"C:\\Users\\d\xffev\\Downloads"))]));
    let disk = LocalDisk::new(env.home());
    assert_eq!(classify_path("%APPDATA%\\run.exe", &env, &disk).unwrap(), PathClass::Untrusted);
}

#[test]
fn a_ci_variable_that_is_not_utf8_marks_the_host_disposable() {
    let isolated = Isolated::new("not-utf8-ci").unwrap();
    let env = Environment::from_os_variables(variables_with(&isolated, &[("CI", not_utf8(b"\xff"))]));
    assert!(BaselineStore::for_environment(&env).ephemeral);
}
