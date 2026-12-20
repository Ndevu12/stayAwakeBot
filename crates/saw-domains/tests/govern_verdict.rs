//! Tests for `saw govern verdict` under a named policy: a tree govern let in, the same tree changed
//! on top, a commit saw does not know, and a held tree the user let in each get their own answer.

use std::fs;

use saw_domains::govern::apply::with_governing;
use saw_domains::govern::let_in_writes::{remember_accepted, remember_applied};
use saw_domains::govern::verdict::decided;
use saw_engine::ledger::clean_trees::CleanKey;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyRequest, Switches, resolve};
use saw_model::documents::govern::GovernField;
use saw_platform::sandbox::Isolated;

fn code_of(fields: &[GovernField]) -> String {
    fields.iter().find_map(|field| if let GovernField::Code(code) = field { Some(code.clone()) } else { None }).unwrap_or_default()
}

#[test]
fn each_state_of_the_folder_gets_its_own_verdict() {
    let isolated = Isolated::new("govern-verdict").unwrap();
    let repo = isolated.folder("repo").unwrap();
    let head = "1234567890abcdef1234567890abcdef12345678".to_string();
    let config = isolated.folder("config").unwrap().join("saw.yml");
    fs::write(&config, "{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: &repo, acts_on: "the open folder", switches: Switches::default() };
    let policy = resolve(&request).policy.expect("a policy");
    let named = policy.fingerprint(&BuildIdentity::from_commit(&"1".repeat(40)).unwrap(), &AdvisoryDatabase::Absent).expect("a fingerprint");
    let codes = with_governing(isolated.sandbox().env(), |governing| {
        let (records, stores) = (governing.records, governing.stores);
        let verdict = |changed: Vec<Vec<u8>>| code_of(&decided(records, stores, &repo, Some(head.clone()), Some(&named), || Some(changed)).0);
        let mut codes = vec![code_of(&decided(records, stores, &repo, None, Some(&named), || None).0), verdict(Vec::new())];
        remember_applied(records, stores, &repo, CleanKey::of(&head, Some(&named)).unwrap().as_text());
        codes.push(verdict(Vec::new()));
        codes.push(verdict(vec![b"a.txt".to_vec()]));
        codes.push(code_of(&decided(records, stores, &repo, Some(head.clone()), Some(&named), || None).0));
        remember_accepted(records, stores, &repo, &head, "suspicious");
        codes.push(verdict(Vec::new()));
        codes
    });
    assert_eq!(codes.unwrap(), ["could-not-answer", "unknown-commit", "let-in", "tree-changed", "could-not-answer", "let-in-by-you"]);
}
