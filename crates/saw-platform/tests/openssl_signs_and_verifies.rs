//! Tests that the GitHub App's JWT signed through each `openssl` saw may find verifies.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::env::{process_environment, Environment};
use saw_platform::network::github::app_installation::Rs256Signer;
use saw_platform::openssl::key_size::modulus_bytes;
use saw_platform::openssl::location::{bundled_with_git_for_windows, find_openssl};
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

fn signs_and_verifies(sandbox: &Isolated, openssl: &Path, index: usize) {
    let key = sandbox.path(&format!("{index}/key.pem")).unwrap();
    let public = sandbox.path(&format!("{index}/public.pem")).unwrap();
    let key_text = key.display().to_string();
    let public_text = public.display().to_string();
    ran(openssl, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &key_text]);
    ran(openssl, &["pkey", "-in", &key_text, "-pubout", "-out", &public_text]);
    let pem = std::fs::read_to_string(&key).unwrap();
    let signer = OpensslSigner { openssl: Some(openssl.to_path_buf()), timeout: OPENSSL_TIME_LIMIT };
    let signature = signer.sign(&pem, SIGNING_INPUT).unwrap_or_else(|why| panic!("{}: {why}", openssl.display()));
    assert_eq!(signature.len(), 256, "{}", openssl.display());
    assert_eq!(modulus_bytes(&pem), Some(256));
    let signed = sandbox.file(&format!("{index}/signed"), SIGNING_INPUT).unwrap().display().to_string();
    let signature_file = sandbox.file(&format!("{index}/signature"), &signature).unwrap().display().to_string();
    let verified = ran(openssl, &["dgst", "-sha256", "-verify", &public_text, "-signature", &signature_file, &signed]);
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Verified OK"), "{}", openssl.display());
}

#[test]
fn every_openssl_found_signs_a_jwt_that_verifies() {
    let sandbox = Isolated::new("openssl-verifies").unwrap();
    for (index, openssl) in openssls().iter().enumerate() {
        signs_and_verifies(&sandbox, openssl, index);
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
