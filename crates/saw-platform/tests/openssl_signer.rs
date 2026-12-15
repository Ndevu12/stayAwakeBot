//! Tests for signing the GitHub App's JWT through `openssl`.

use std::path::{Path, PathBuf};

use saw_platform::search_paths::SearchRules;

use saw_platform::env::Environment;
use saw_platform::network::github::app_installation::Rs256Signer;
use saw_platform::openssl::config::configuration_for;
use saw_platform::openssl::key_size::modulus_bytes;
use saw_platform::openssl::location::{bundled_with_git_for_windows, find_openssl, on_path_outside};
use saw_platform::openssl::rs256::{OpensslSigner, OPENSSL_TIME_LIMIT};
use saw_platform::sandbox::Isolated;

/// A PKCS#1 key whose modulus is 256 bytes, which no signer can use.
const SHAPED_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIBCAIBAAKCAQEAwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHB\nwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHB\nwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHB\nwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHB\nwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHB\nwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwQ==\n-----END RSA PRIVATE KEY-----\n";
const NOT_A_KEY: &str = "-----BEGIN PRIVATE KEY-----\nTUlJRXZnSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NCS2d3Z2dTa0FnRUFBb0lCQVFD\n-----END PRIVATE KEY-----\n";

fn system_signer() -> Option<OpensslSigner> {
    let signer = OpensslSigner::found(&Environment::from_process(), None, &[]);
    if signer.openssl.is_none() && cfg!(windows) {
        eprintln!("no openssl on this Windows machine");
        return None;
    }
    assert!(signer.openssl.is_some(), "the system's openssl is found off Windows");
    Some(signer)
}

#[cfg(unix)]
fn stand_in(sandbox: &Isolated, name: &str, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = sandbox.file(name, format!("#!/bin/sh\n{script}").as_bytes()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn a_missing_openssl_is_named_and_says_how_to_install_it() {
    let signer = OpensslSigner { openssl: None, timeout: OPENSSL_TIME_LIMIT };
    let why = signer.sign(NOT_A_KEY, b"header.payload").unwrap_err();
    assert!(why.starts_with("the GitHub App key needs openssl, which is not installed; run `"), "{why}");
}

#[test]
fn an_encrypted_key_is_refused_as_main_words_it() {
    let signer = OpensslSigner { openssl: None, timeout: OPENSSL_TIME_LIMIT };
    let why = signer.sign("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n", b"x").unwrap_err();
    assert_eq!(why, "encrypted private keys are unsupported — provide an unencrypted PEM");
}

#[test]
fn a_key_openssl_refuses_is_named_with_its_reason_and_none_of_the_key() {
    let _sandbox = Isolated::new("openssl-refused").unwrap();
    let Some(signer) = system_signer() else { return };
    let why = signer.sign(NOT_A_KEY, b"header.payload").unwrap_err();
    assert!(why.starts_with("openssl refused the private key: "), "{why}");
    assert!(why.len() > "openssl refused the private key: ".len(), "{why}");
    assert!(!why.contains("TUlJRXZnSUJBREFOQmdr"), "{why}");
}

#[test]
fn a_one_line_key_openssl_refuses_is_never_echoed() {
    let _sandbox = Isolated::new("openssl-one-line").unwrap();
    let Some(signer) = system_signer() else { return };
    let one_line = "-----BEGIN PRIVATE KEY-----TUlJRXZnSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NC-----END PRIVATE KEY-----";
    let why = signer.sign(one_line, b"header.payload").unwrap_err();
    assert!(why.starts_with("openssl refused the private key: "), "{why}");
    assert!(!why.contains("TUlJRXZnSUJBREFOQmdr"), "{why}");
    let reason = why.trim_start_matches("openssl refused the private key: ");
    assert!(reason == "it gave no reason that can be shown" || reason.split("; ").all(|line| line.contains(":error:")), "{why}");
}

#[test]
fn the_modulus_size_is_read_from_the_key() {
    assert_eq!(modulus_bytes(SHAPED_KEY), Some(256));
    assert_eq!(modulus_bytes(&SHAPED_KEY.replace('\n', "\r\n")), Some(256));
    assert_eq!(modulus_bytes(NOT_A_KEY), None);
    assert_eq!(modulus_bytes(""), None);
    assert_eq!(modulus_bytes(&SHAPED_KEY.replace("RSA PRIVATE KEY", "PRIVATE KEY")), None);
}

#[cfg(unix)]
#[test]
fn a_repositorys_openssl_on_path_is_never_taken_off_windows() {
    let sandbox = Isolated::new("openssl-system-only").unwrap();
    let planted = stand_in(&sandbox, "repo/node_modules/.bin/openssl", "exit 0\n");
    let path = format!("{}:/usr/bin:/bin", planted.parent().unwrap().display());
    let env = Environment::from_variables([("PATH".to_string(), path)].into_iter().collect());
    let found = find_openssl(&env, None, &[]);
    assert_ne!(found.as_deref(), Some(planted.as_path()));
    assert!(found.as_deref().is_some_and(|program| program == Path::new("/usr/bin/openssl") || program == Path::new("/bin/openssl")), "{found:?}");
}

#[test]
fn path_folders_in_the_working_folder_or_a_repository_are_skipped() {
    let sandbox = Isolated::new("openssl-path-outside").unwrap();
    let name = if cfg!(windows) { "openssl.exe" } else { "openssl" };
    let separator = if cfg!(windows) { ";" } else { ":" };
    for folder in ["work/node_modules/.bin", "scanned/bin", "tools/bin"] {
        sandbox.file(&format!("{folder}/{name}"), b"").unwrap();
    }
    let root = sandbox.root();
    let rules = SearchRules { working_folder: Some(root.join("work")), home: root.join("home"), windows: cfg!(windows) };
    let entries = [root.join("work").join("node_modules").join(".bin"), root.join("scanned").join("bin"), root.join("tools").join("bin")];
    let path = [".".to_string()].into_iter().chain(entries.iter().map(|entry| entry.display().to_string())).collect::<Vec<_>>().join(separator);
    let runnable = |candidate: &str| Path::new(candidate).is_file();
    let found = on_path_outside(&path, ".EXE", &rules, &[root.join("scanned")], &runnable);
    assert_eq!(found, Some(entries[2].join(name)));
    assert_eq!(on_path_outside(&entries[..2].iter().map(|entry| entry.display().to_string()).collect::<Vec<_>>().join(separator), ".EXE", &rules, &[root.join("scanned")], &runnable), None);
}

#[cfg(unix)]
#[test]
fn the_key_reaches_openssl_through_a_pipe_and_never_its_arguments() {
    let sandbox = Isolated::new("openssl-pipe").unwrap();
    let program = stand_in(&sandbox, "bin/openssl", "printf '%s\\n' \"$@\" > \"$0.args\"\ncat /dev/fd/3 > \"$0.key\"\ncat > \"$0.data\"\nhead -c 256 /dev/zero\n");
    let signer = OpensslSigner { openssl: Some(program.clone()), timeout: OPENSSL_TIME_LIMIT };
    let key = SHAPED_KEY;
    assert_eq!(signer.sign(key, b"header.payload").unwrap(), vec![0u8; 256]);
    let read = |suffix: &str| std::fs::read(format!("{}.{suffix}", program.display())).unwrap();
    assert_eq!(read("key"), key.as_bytes());
    assert_eq!(read("data"), b"header.payload");
    let arguments = String::from_utf8(read("args")).unwrap();
    assert_eq!(arguments, "dgst\n-sha256\n-binary\n-passin\npass:\n-sign\n/dev/fd/3\n");
}

#[cfg(unix)]
#[test]
fn an_answer_that_is_not_a_signature_is_named() {
    let sandbox = Isolated::new("openssl-malformed").unwrap();
    let program = stand_in(&sandbox, "bin/openssl", "cat > /dev/null\nhead -c 255 /dev/zero\n");
    let signer = OpensslSigner { openssl: Some(program), timeout: OPENSSL_TIME_LIMIT };
    assert_eq!(signer.sign(SHAPED_KEY, b"x").unwrap_err(), "openssl answered 255 bytes, not the key's 256-byte RS256 signature");
    assert_eq!(signer.sign(NOT_A_KEY, b"x").unwrap_err(), "the private key is not an unencrypted RSA key in PEM");
}

#[cfg(unix)]
#[test]
fn an_openssl_that_does_not_answer_in_time_is_named() {
    let sandbox = Isolated::new("openssl-slow").unwrap();
    let program = stand_in(&sandbox, "bin/openssl", "exec sleep 5\n");
    let signer = OpensslSigner { openssl: Some(program), timeout: std::time::Duration::from_millis(200) };
    assert_eq!(signer.sign(NOT_A_KEY, b"x").unwrap_err(), "openssl did not sign within 200ms");
}

fn install(sandbox: &Isolated, files: &[&str]) -> PathBuf {
    for file in files {
        sandbox.file(&format!("Git/{file}"), b"").unwrap();
    }
    sandbox.root().join("Git")
}

fn bundled(git: &Path) -> Option<PathBuf> {
    bundled_with_git_for_windows(git, &|candidate: &Path| candidate.is_file())
}

#[test]
fn the_openssl_git_for_windows_ships_is_found_from_its_git() {
    let sandbox = Isolated::new("openssl-git-for-windows").unwrap();
    let root = install(&sandbox, &["cmd/git.exe", "bin/git.exe", "mingw64/bin/git.exe", "mingw64/bin/openssl.exe", "usr/bin/openssl.exe"]);
    let native = root.join("mingw64").join("bin").join("openssl.exe");
    for git in ["cmd/git.exe", "bin/git.exe", "mingw64/bin/git.exe"] {
        assert_eq!(bundled(&root.join(git)), Some(native.clone()), "{git}");
    }
}

#[test]
fn the_msys_openssl_is_the_last_place_looked() {
    let sandbox = Isolated::new("openssl-git-for-windows-msys").unwrap();
    let root = install(&sandbox, &["cmd/git.exe", "usr/bin/openssl.exe"]);
    assert_eq!(bundled(&root.join("cmd/git.exe")), Some(root.join("usr").join("bin").join("openssl.exe")));
}

#[test]
fn a_git_without_a_bundled_openssl_finds_none() {
    let sandbox = Isolated::new("openssl-min-git").unwrap();
    let root = install(&sandbox, &["cmd/git.exe", "mingw64/bin/git.exe", "tools/git.exe", "openssl.exe", "usr/bin/openssl.exe.bak"]);
    for git in ["cmd/git.exe", "mingw64/bin/git.exe", "tools/git.exe"] {
        assert_eq!(bundled(&root.join(git)), None, "{git}");
    }
}

#[test]
fn a_folder_spelled_another_way_into_the_working_folder_or_a_repository_is_skipped() {
    let sandbox = Isolated::new("openssl-path-spelled").unwrap();
    let name = if cfg!(windows) { "openssl.exe" } else { "openssl" };
    let separator = if cfg!(windows) { ";" } else { ":" };
    for folder in ["work/node_modules/.bin", "scanned/bin", "tools/bin"] {
        sandbox.file(&format!("{folder}/{name}"), b"").unwrap();
    }
    let root = sandbox.root();
    let rules = SearchRules { working_folder: Some(root.join("work")), home: root.join("home"), windows: cfg!(windows) };
    let runnable = |candidate: &str| Path::new(candidate).is_file();
    let mut spellings = vec![
        root.join("tools").join("..").join("work").join("node_modules").join(".bin"),
        root.join("work").join(".").join("node_modules").join(".bin"),
        root.join("tools").join("..").join("scanned").join("bin"),
        root.join("nowhere").join("bin"),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("work"), root.join("linked-work")).unwrap();
        std::os::unix::fs::symlink(root.join("scanned").join("bin"), root.join("linked-scanned")).unwrap();
        spellings.push(root.join("linked-work").join("node_modules").join(".bin"));
        spellings.push(root.join("linked-scanned"));
    }
    let repositories = [root.join("tools").join("..").join("scanned")];
    for spelled in &spellings {
        let path = spelled.display().to_string();
        assert_eq!(on_path_outside(&path, ".EXE", &rules, &repositories, &runnable), None, "{path}");
    }
    let outside = root.join("work").join("..").join("tools").join("bin");
    let path = spellings.iter().chain([&outside]).map(|entry| entry.display().to_string()).collect::<Vec<_>>().join(separator);
    assert_eq!(on_path_outside(&path, ".EXE", &rules, &repositories, &runnable), Some(outside.join(name)));
}

#[test]
fn a_windows_openssl_reads_only_its_own_install_configuration() {
    let sandbox = Isolated::new("openssl-configuration").unwrap();
    let root = sandbox.root();
    for file in ["native/bin/openssl.exe", "native/etc/ssl/openssl.cnf", "bare/bin/openssl.exe", "msys/bin/openssl.exe", "msys/bin/msys-2.0.dll", "msys/ssl/openssl.cnf", "msys-bare/bin/openssl.exe", "msys-bare/bin/msys-2.0.dll"] {
        sandbox.file(file, b"").unwrap();
    }
    let openssl = |install: &str| root.join(install).join("bin").join("openssl.exe");
    assert_eq!(configuration_for(&openssl("native")), Ok(root.join("native").join("etc").join("ssl").join("openssl.cnf").into_os_string()));
    assert_eq!(configuration_for(&openssl("bare")), Ok("NUL".into()));
    assert_eq!(configuration_for(&openssl("msys")), Ok(root.join("msys").join("ssl").join("openssl.cnf").into_os_string()));
    let why = configuration_for(&openssl("msys-bare")).unwrap_err();
    assert!(why.ends_with("has no configuration file of its own beside it"), "{why}");
}
