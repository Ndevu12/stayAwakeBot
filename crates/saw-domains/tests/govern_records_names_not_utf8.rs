//! Govern's per-folder records key a folder that is not UTF-8 by its bytes, and let-in contents read
//! back to the bytes of their names, apart from names differing in one such byte.
#![cfg(unix)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_domains::govern::held_commands::folder_key;
use saw_domains::govern::let_in_records::blobs_let_in;
use saw_domains::govern::status::StatusRecords;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyRequest, Switches, resolve};
use saw_engine::records::Records;
use saw_git::{Folders, Git};
use saw_platform::os_text::os_text;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::real_path;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;
use sha2::{Digest, Sha256};

const MODE: &str = "100644";
const BLOB: &str = "0123456789abcdef0123456789abcdef01234567";

fn place(parent: &Path, bytes: &[u8]) -> PathBuf {
    parent.join(OsStr::from_bytes(bytes))
}

fn git_of(isolated: &Isolated) -> Git {
    Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, isolated.sandbox().env().os_variables().clone())
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

fn bytes_of(value: &Value) -> Vec<u8> {
    encoded(&value.to_surrogate_text().unwrap()).unwrap()
}

#[test]
fn a_folder_is_keyed_by_its_bytes_and_a_utf8_one_by_its_text() {
    let key = |bytes: &[u8]| folder_key(Path::new(OsStr::from_bytes(bytes)));
    let digest: String = Sha256::digest("/work/café".as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(key("/work/café".as_bytes()), digest[..32]);
    let (acute, grave, replaced) = (key(b"/work/caf\xe9"), key(b"/work/caf\xe8"), key("/work/caf\u{fffd}".as_bytes()));
    assert!(acute != grave && acute != replaced && grave != replaced);
}

#[test]
fn two_folders_differing_in_a_byte_not_utf8_keep_two_status_records() {
    let isolated = Isolated::new("govern-status-not-utf8").unwrap();
    let git = git_of(&isolated);
    let stores = isolated.sandbox().stores();
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, &git);
    let status = StatusRecords { records: &records, folder: stores.govern_status() };
    let (acute, grave) = (place(isolated.root(), b"caf\xe9"), place(isolated.root(), b"caf\xe8"));
    status.write(&acute, "checking", None, &[], None);
    status.write(&grave, "held", None, &[], None);
    assert_ne!(status.path(&acute), status.path(&grave));
    for (folder, phase) in [(&acute, "checking"), (&grave, "held")] {
        let record = status.read(folder).unwrap();
        assert_eq!(bytes_of(&record.get("repo").unwrap()), folder.as_os_str().as_bytes());
        assert_eq!(record.get("phase").unwrap().as_text(), Some(phase));
    }
}

#[test]
fn a_content_let_in_is_read_as_the_bytes_of_its_name_for_its_own_folder_only() {
    let isolated = Isolated::new("govern-let-in-not-utf8").unwrap();
    let git = git_of(&isolated);
    let stores = isolated.sandbox().stores();
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, &git);
    let config = isolated.file("config.yml", b"").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap().fingerprint(&BuildIdentity::from_commit(&"a".repeat(40)).unwrap(), &AdvisoryDatabase::Absent).unwrap();
    let (acute, grave) = (place(isolated.root(), b"repo-\xe9"), place(isolated.root(), b"repo-\xe8"));
    let name = |points: &[u32]| Value::text(saw_utils::encodings::surrogate_text::SurrogateText::from_code_points(points.to_vec()));
    let entry = |path: Value| Value::list(vec![path, text(MODE), text(BLOB)]);
    let blobs = Value::list(vec![
        entry(Value::text(os_text(OsStr::from_bytes(b"caf\xe9.txt")))),
        entry(name(&[0x63, 0x61, 0x66, 0xDCC3, 0xDCA9, 0x2E, 0x74, 0x78, 0x74])),
    ]);
    let kept = Value::map(vec![(text("policy"), text(policy.as_text())), (text("blobs"), blobs)]);
    let record = Value::map(vec![(Value::text(os_text(real_path(&acute).as_os_str())), kept)]);
    std::fs::create_dir_all(stores.govern_let_in_blobs().parent().unwrap()).unwrap();
    std::fs::write(stores.govern_let_in_blobs(), dumps(&record).unwrap()).unwrap();
    assert!(loads(&std::fs::read_to_string(stores.govern_let_in_blobs()).unwrap()).is_ok());
    let let_in: Vec<(Vec<u8>, String, String)> = blobs_let_in(&records, &stores, &acute, Some(&policy)).into_iter().collect();
    assert_eq!(let_in, [(b"caf\xe9.txt".to_vec(), MODE.to_string(), BLOB.to_string())]);
    assert!(blobs_let_in(&records, &stores, &grave, Some(&policy)).is_empty());
}
