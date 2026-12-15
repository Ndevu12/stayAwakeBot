//! Tests that the GitHub App's JWT signed through each `openssl` saw may find verifies.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::env::{process_environment, Environment};
use saw_platform::network::github::app_installation::Rs256Signer;
use saw_platform::openssl::key_size::modulus_bytes;
use saw_platform::openssl::location::{bundled_with_git_for_windows, find_openssl};
#[cfg(windows)]
use saw_platform::openssl::config::{configuration_for, OPENSSL_CONF};
use saw_platform::openssl::location::resolved;
#[cfg(windows)]
use saw_platform::openssl::location::on_path_in_system_folders;
#[cfg(windows)]
use saw_platform::programs::on_path::runnable_file;
#[cfg(windows)]
use saw_platform::system_programs::system_install_folders;
#[cfg(windows)]
use saw_platform::programs::secret_pipe::run_reading_secret;
use saw_platform::openssl::rs256::{OpensslSigner, OPENSSL_TIME_LIMIT};
use saw_platform::programs::on_path::program_on_path;
use saw_platform::programs::{run, Finished, Invocation};
use saw_platform::sandbox::Isolated;

const SIGNING_INPUT: &[u8] = b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjEsImV4cCI6NjAwLCJpc3MiOiI3In0";

fn ran(program: &Path, args: &[&str]) -> Finished {
    let invocation = Invocation {
        program: program.to_path_buf(),
        args: args.iter().map(|arg| arg.to_string()).collect(),
        env: process_environment().into_iter().collect(),
        timeout: Duration::from_secs(120),
        ..Invocation::default()
    };
    let done = run(&invocation).unwrap();
    assert!(done.succeeded(), "{} {args:?}: {}", program.display(), String::from_utf8_lossy(&done.stderr));
    done
}

/// Name a sandbox path as openssl is given it: its folder resolved, with no verbatim prefix.
fn for_openssl(path: &Path) -> String {
    let folder = resolved(path.parent().unwrap()).unwrap();
    folder.join(path.file_name().unwrap()).display().to_string()
}

/// List each copy of openssl Git for Windows ships beside the git on PATH, naming every place tried
/// when there is none.
fn bundled_copies() -> Vec<PathBuf> {
    let git = program_on_path("git", &Environment::from_process());
    let tried = std::cell::RefCell::new(Vec::new());
    let mut copies = Vec::new();
    if let Some(git) = &git {
        for place in [["mingw64", "bin", "openssl.exe"], ["usr", "bin", "openssl.exe"]] {
            let ending: PathBuf = place.iter().collect();
            let present = |candidate: &Path| {
                tried.borrow_mut().push(candidate.to_path_buf());
                candidate.ends_with(&ending) && candidate.is_file()
            };
            copies.extend(bundled_with_git_for_windows(git, &present));
        }
    }
    assert!(!cfg!(windows) || !copies.is_empty(), "no openssl beside git {git:?}; tried {:?}", tried.borrow());
    copies
}

/// List the lookup's pick and each copy Git for Windows ships.
fn openssls() -> Vec<PathBuf> {
    let env = Environment::from_process();
    let git = program_on_path("git", &env);
    let mut found: Vec<PathBuf> = find_openssl(&env, git.as_deref()).into_iter().collect();
    if cfg!(windows) {
        found.extend(bundled_copies());
    }
    assert!(!found.is_empty(), "openssl is found, git {git:?}");
    found
}

/// Make a key and its public half in the sandbox.
fn made_key(sandbox: &Isolated, openssl: &Path, index: usize) -> (String, String) {
    let key = for_openssl(&sandbox.path(&format!("{index}/key.pem")).unwrap());
    let public = for_openssl(&sandbox.path(&format!("{index}/public.pem")).unwrap());
    ran(openssl, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &key]);
    ran(openssl, &["pkey", "-in", &key, "-pubout", "-out", &public]);
    (std::fs::read_to_string(&key).unwrap(), public)
}

fn verifies(sandbox: &Isolated, openssl: &Path, index: usize, signature: &[u8], public: &str) {
    assert_eq!(signature.len(), 256, "{}", openssl.display());
    let signed = for_openssl(&sandbox.file(&format!("{index}/signed"), SIGNING_INPUT).unwrap());
    let signature_file = for_openssl(&sandbox.file(&format!("{index}/signature"), signature).unwrap());
    let verified = ran(openssl, &["dgst", "-sha256", "-verify", public, "-signature", &signature_file, &signed]);
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Verified OK"), "{}", openssl.display());
}

fn signs_and_verifies(sandbox: &Isolated, openssl: &Path, index: usize) {
    let (pem, public) = made_key(sandbox, openssl, index);
    let signer = OpensslSigner { openssl: Some(openssl.to_path_buf()), timeout: OPENSSL_TIME_LIMIT };
    let signature = signer.sign(&pem, SIGNING_INPUT).unwrap_or_else(|why| panic!("{}: {why}", openssl.display()));
    assert_eq!(modulus_bytes(&pem), Some(256));
    verifies(sandbox, openssl, index, &signature, &public);
}

#[test]
fn every_openssl_found_signs_a_jwt_that_verifies() {
    let sandbox = Isolated::new("openssl-verifies").unwrap();
    for (index, openssl) in openssls().iter().enumerate() {
        signs_and_verifies(&sandbox, openssl, index);
    }
}

/// Find a native openssl: one with no MSYS runtime beside it, from Git for Windows or on PATH.
#[cfg(windows)]
fn native_openssl() -> PathBuf {
    let env = Environment::from_process();
    let path = env.variables().iter().find(|(name, _)| name.eq_ignore_ascii_case("PATH")).map(|(_, value)| value.clone()).unwrap_or_default();
    let on_path = path.split(';').filter(|entry| !entry.is_empty()).map(|entry| Path::new(entry.trim_matches('"')).join("openssl.exe"));
    let candidates: Vec<PathBuf> = bundled_copies().into_iter().chain(on_path).collect();
    let native = candidates.iter().find(|candidate| candidate.is_file() && !candidate.with_file_name("msys-2.0.dll").is_file());
    native.cloned().unwrap_or_else(|| panic!("no native openssl among {candidates:?}"))
}

#[cfg(windows)]
#[test]
fn on_windows_each_bundled_openssl_signs_with_its_own_configuration() {
    let sandbox = Isolated::new("openssl-windows-configuration").unwrap();
    for (index, openssl) in bundled_copies().into_iter().enumerate() {
        let own = configuration_for(&openssl).unwrap_or_else(|why| panic!("{}: {why}", openssl.display()));
        assert!(Path::new(&own).is_file() && Path::new(&own).ends_with("openssl.cnf"), "{}: {own:?}", openssl.display());
        signs_and_verifies(&sandbox, &openssl, index);
    }
}

#[cfg(windows)]
#[test]
fn on_windows_a_native_openssl_signs_with_the_null_configuration() {
    let sandbox = Isolated::new("openssl-windows-null-configuration").unwrap();
    let openssl = native_openssl();
    let (pem, public) = made_key(&sandbox, &openssl, 0);
    let mut env: std::collections::BTreeMap<_, _> = process_environment().into_iter().filter(|(name, _)| name.eq_ignore_ascii_case("SystemRoot")).collect();
    env.insert(OPENSSL_CONF.into(), "NUL".into());
    let invocation = Invocation { program: openssl.clone(), env, stdin: Some(SIGNING_INPUT.to_vec()), timeout: OPENSSL_TIME_LIMIT, ..Invocation::default() };
    let arguments = |key: &str| ["dgst", "-sha256", "-binary", "-passin", "pass:", "-sign", key].map(String::from).to_vec();
    let done = run_reading_secret(&invocation, pem.as_bytes(), &arguments).unwrap();
    assert!(done.succeeded(), "{}", String::from_utf8_lossy(&done.stderr));
    verifies(&sandbox, &openssl, 0, &done.stdout, &public);
}

#[cfg(windows)]
#[test]
fn on_windows_an_openssl_on_path_is_taken_only_from_a_system_folder() {
    let sandbox = Isolated::new("openssl-windows-system-folders").unwrap();
    let planted = sandbox.file("tools/openssl.exe", b"").unwrap();
    let folders = system_install_folders();
    assert!(!folders.is_empty(), "Windows names its program folders");
    assert!(folders.iter().all(|folder| folder.file_name().is_some_and(|name| name.to_string_lossy().to_lowercase().starts_with("program files"))), "{folders:?}");
    let runnable = |candidate: &str| runnable_file(Path::new(candidate));
    let planted_path = planted.parent().unwrap().display().to_string();
    assert_eq!(on_path_in_system_folders(&planted_path, ".EXE", true, &folders, &runnable), None);
    let git_copy = bundled_copies().remove(0);
    let path = format!("{planted_path};{}", git_copy.parent().unwrap().display());
    let found = on_path_in_system_folders(&path, ".EXE", true, &folders, &runnable);
    assert_eq!(found.as_deref().and_then(resolved), resolved(&git_copy), "{found:?}");
    let resolved_git = resolved(&program_on_path("git", &Environment::from_process()).unwrap());
    assert!(resolved_git.is_some_and(|git| bundled_with_git_for_windows(&git, &runnable_file).is_some()));
}

#[cfg(windows)]
#[test]
fn on_windows_the_key_reaches_the_program_through_a_pipe_and_never_its_arguments() {
    let sandbox = Isolated::new("openssl-windows-pipe").unwrap();
    sandbox.file("standin/signature.bin", &[7u8; 256]).unwrap();
    let script = "@echo off\r\necho %*> \"%~dp0args.txt\"\r\ntype \"%~7\" > \"%~dp0key.txt\"\r\ncopy /b \"%~7\" \"%~dp0key.bin\" > nul\r\ntype \"%~dp0signature.bin\"\r\n";
    let program = resolved(&sandbox.file("standin/openssl.cmd", script.as_bytes()).unwrap()).unwrap();
    let made = sandbox.path("made/key.pem").unwrap();
    ran(&openssls()[0], &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &for_openssl(&made)]);
    let key = std::fs::read_to_string(&made).unwrap();
    let key = key.as_str();
    let signer = OpensslSigner { openssl: Some(program.clone()), timeout: OPENSSL_TIME_LIMIT };
    assert_eq!(signer.sign(key, SIGNING_INPUT).unwrap(), vec![7u8; 256]);
    let folder = program.parent().unwrap();
    let typed = std::fs::read(folder.join("key.txt")).unwrap();
    let copied = std::fs::read(folder.join("key.bin")).unwrap_or_default();
    let reports = [("type", difference(&typed, key.as_bytes())), ("copy /b", difference(&copied, key.as_bytes()))];
    assert!(reports.iter().all(|(_, report)| report.is_none()), "{reports:?}");
    let arguments = std::fs::read_to_string(folder.join("args.txt")).unwrap();
    assert!(arguments.contains(r"-sign \\.\pipe\saw-secret-"), "{arguments}");
    assert!(key.lines().filter(|line| !line.starts_with("-----")).all(|line| !arguments.contains(line)), "{arguments}");
}

/// Describe where two byte strings first differ, with their lengths and the bytes around it.
#[cfg(windows)]
fn difference(got: &[u8], want: &[u8]) -> Option<String> {
    if got == want {
        return None;
    }
    let first = got.iter().zip(want).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
    let around = |bytes: &[u8]| format!("{:?}", String::from_utf8_lossy(&bytes[first.saturating_sub(8)..(first + 16).min(bytes.len())]));
    Some(format!("got {} bytes, want {}, first difference at {first}: got {} want {}", got.len(), want.len(), around(got), around(want)))
}
