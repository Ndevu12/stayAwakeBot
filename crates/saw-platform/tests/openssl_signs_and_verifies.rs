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
use saw_platform::openssl::location::on_path_outside;
#[cfg(windows)]
use saw_platform::programs::secret_pipe::run_reading_secret;
#[cfg(windows)]
use saw_platform::search_paths::SearchRules;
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
    let mut found: Vec<PathBuf> = find_openssl(&env, git.as_deref(), &[]).into_iter().collect();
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
#[allow(unsafe_code)]
fn short_name(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut buffer = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated and the buffer is a local of the given length.
    let length = unsafe { windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    assert!(length > 0 && length < buffer.len(), "{}: {}", path.display(), std::io::Error::last_os_error());
    PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]))
}

#[cfg(windows)]
#[test]
fn on_windows_the_working_folder_spelled_another_way_is_still_skipped() {
    let sandbox = Isolated::new("openssl-windows-spellings").unwrap();
    let bin = sandbox.file("work/bin/openssl.exe", b"").unwrap().parent().unwrap().to_path_buf();
    let work = std::fs::canonicalize(sandbox.root().join("work")).unwrap();
    let plain = work.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let (drive, rest) = plain.split_once(':').expect("the sandbox is on a drive");
    let mut spellings = vec![short_name(Path::new(&plain)), PathBuf::from(format!(r"\\?\{plain}")), PathBuf::from(&plain)];
    let shared = PathBuf::from(format!(r"\\localhost\{drive}${rest}"));
    if std::fs::metadata(&shared).is_ok() {
        spellings.push(shared);
    } else {
        eprintln!("the drive's administrative share is not reachable here: {}", shared.display());
    }
    let runnable = |candidate: &str| Path::new(candidate).is_file();
    let home = sandbox.root().join("home");
    for working in &spellings {
        for folder in spellings.iter().map(|spelled| spelled.join("bin")).chain([bin.clone()]) {
            let rules = SearchRules { working_folder: Some(working.clone()), home: home.clone(), windows: true };
            let path = folder.display().to_string();
            assert_eq!(on_path_outside(&path, ".EXE", &rules, &[], &runnable), None, "working {} PATH {path}", working.display());
            let rules = SearchRules { working_folder: None, home: home.clone(), windows: true };
            assert_eq!(on_path_outside(&path, ".EXE", &rules, std::slice::from_ref(working), &runnable), None, "repository {} PATH {path}", working.display());
        }
    }
}

#[cfg(windows)]
#[test]
fn on_windows_the_key_reaches_the_program_through_a_pipe_and_never_its_arguments() {
    let sandbox = Isolated::new("openssl-windows-pipe").unwrap();
    sandbox.file("standin/signature.bin", &[7u8; 256]).unwrap();
    let script = "@echo off\r\necho %*> \"%~dp0args.txt\"\r\ntype \"%~7\" > \"%~dp0key.txt\"\r\ntype \"%~dp0signature.bin\"\r\n";
    let program = sandbox.file("standin/openssl.cmd", script.as_bytes()).unwrap();
    let made = sandbox.path("made/key.pem").unwrap();
    ran(&openssls()[0], &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &made.display().to_string()]);
    let key = std::fs::read_to_string(&made).unwrap();
    let key = key.as_str();
    let signer = OpensslSigner { openssl: Some(program.clone()), timeout: OPENSSL_TIME_LIMIT };
    assert_eq!(signer.sign(key, SIGNING_INPUT).unwrap(), vec![7u8; 256]);
    let folder = program.parent().unwrap();
    assert_eq!(std::fs::read(folder.join("key.txt")).unwrap(), key.as_bytes());
    let arguments = std::fs::read_to_string(folder.join("args.txt")).unwrap();
    assert!(arguments.contains(r"-sign \\.\pipe\saw-secret-"), "{arguments}");
    assert!(key.lines().filter(|line| !line.starts_with("-----")).all(|line| !arguments.contains(line)), "{arguments}");
}
