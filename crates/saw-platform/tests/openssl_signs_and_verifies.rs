//! Tests that the GitHub App's JWT signed through each `openssl` saw may find verifies.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::env::{process_environment, Environment};
use saw_platform::network::github::app_installation::Rs256Signer;
use saw_platform::openssl::key_size::modulus_bytes;
use saw_platform::openssl::location::{bundled_with_git_for_windows, find_openssl};
#[cfg(windows)]
use saw_platform::openssl::config::{configuration_for, OPENSSL_CONF};
#[cfg(windows)]
use saw_platform::openssl::location::{on_path_in_system_folders, resolved};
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

/// List the lookup's pick and, on Windows, each copy Git for Windows ships.
fn openssls() -> Vec<PathBuf> {
    let env = Environment::from_process();
    let git = program_on_path("git", &env);
    let mut found: Vec<PathBuf> = find_openssl(&env, git.as_deref()).into_iter().collect();
    if cfg!(windows) {
        let git = git.expect("git is on PATH");
        for place in [["mingw64", "bin", "openssl.exe"], ["usr", "bin", "openssl.exe"]] {
            let ending: PathBuf = place.iter().collect();
            let forced = bundled_with_git_for_windows(&git, &|candidate: &Path| candidate.ends_with(&ending) && candidate.is_file());
            found.extend(forced);
        }
        assert!(found.len() >= 2, "Git for Windows ships an openssl: {found:?}");
    }
    assert!(!found.is_empty(), "openssl is found");
    found
}

/// Make a key and its public half in the sandbox. Returns the key's PEM and the public half's path.
fn made_key(sandbox: &Isolated, openssl: &Path, index: usize) -> (String, String) {
    let key = sandbox.path(&format!("{index}/key.pem")).unwrap().display().to_string();
    let public = sandbox.path(&format!("{index}/public.pem")).unwrap().display().to_string();
    ran(openssl, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &key]);
    ran(openssl, &["pkey", "-in", &key, "-pubout", "-out", &public]);
    (std::fs::read_to_string(&key).unwrap(), public)
}

fn verifies(sandbox: &Isolated, openssl: &Path, index: usize, signature: &[u8], public: &str) {
    assert_eq!(signature.len(), 256, "{}", openssl.display());
    let signed = sandbox.file(&format!("{index}/signed"), SIGNING_INPUT).unwrap().display().to_string();
    let signature_file = sandbox.file(&format!("{index}/signature"), signature).unwrap().display().to_string();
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

#[cfg(windows)]
fn git_for_windows_copy(place: [&str; 3]) -> PathBuf {
    let git = program_on_path("git", &Environment::from_process()).expect("git is on PATH");
    let ending: PathBuf = place.iter().collect();
    bundled_with_git_for_windows(&git, &|candidate: &Path| candidate.ends_with(&ending) && candidate.is_file()).expect("Git for Windows ships this openssl")
}

#[cfg(windows)]
#[test]
fn on_windows_each_bundled_openssl_signs_with_its_own_configuration() {
    let sandbox = Isolated::new("openssl-windows-configuration").unwrap();
    for (index, place) in [["mingw64", "bin", "openssl.exe"], ["usr", "bin", "openssl.exe"]].into_iter().enumerate() {
        let openssl = git_for_windows_copy(place);
        let own = configuration_for(&openssl).unwrap_or_else(|why| panic!("{}: {why}", openssl.display()));
        assert!(Path::new(&own).is_file() && Path::new(&own).ends_with("openssl.cnf"), "{}: {own:?}", openssl.display());
        signs_and_verifies(&sandbox, &openssl, index);
    }
}

#[cfg(windows)]
#[test]
fn on_windows_a_native_openssl_signs_with_the_null_configuration() {
    let sandbox = Isolated::new("openssl-windows-null-configuration").unwrap();
    let openssl = git_for_windows_copy(["mingw64", "bin", "openssl.exe"]);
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
    let git_copy = git_for_windows_copy(["mingw64", "bin", "openssl.exe"]);
    let path = format!("{planted_path};{}", git_copy.parent().unwrap().display());
    let found = on_path_in_system_folders(&path, ".EXE", true, &folders, &runnable);
    assert_eq!(found.as_deref().and_then(resolved), resolved(&git_copy), "{found:?}");
    let resolved_git = resolved(&program_on_path("git", &Environment::from_process()).unwrap());
    assert!(resolved_git.is_some_and(|git| bundled_with_git_for_windows(&git, &runnable_file).is_some()));
}
