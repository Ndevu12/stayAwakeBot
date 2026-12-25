//! A gate's pin comes from the release GitHub names or the operator does, and only from one that installs
//! saw from a hash lock.

use std::cell::RefCell;

use saw_domains::gate::{ReleasePin, Unresolved, resolve_pin};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EARLIER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TOKEN: &str = "fixture-token-value";
const LATEST: (&str, u16, &str) = ("/releases/latest", 200, r#"{"tag_name": "v1.4.0"}"#);
const TAGGED: (&str, u16, &str) = ("/commits/refs/tags/v1.4.0", 200, r#"{"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#);
const LOCKED: &str = r#"[{"name": "stayawakebot-0.9.0.txt"}, {"name": "stayawakebot-0.21.0.txt"}, {"name": "stayawakebot-0.20.1.txt"}, {"name": "stayawakebot-1.txt"}, {"name": "README.md"}]"#;

/// Resolve a pin against a script of addresses and what they answer, a 404 for any other. Gives the
/// pin and each address asked, marked when it was signed.
fn resolved(named: Option<&str>, token: Option<&str>, script: &[(&str, u16, &str)]) -> (Result<ReleasePin, Unresolved>, Vec<String>) {
    let asked = RefCell::new(Vec::new());
    let fetch = |request: &Request| -> Result<Response, NetworkError> {
        let signed = request.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
        let address = format!("{}{}", request.url.trim_start_matches("https://api.github.com/repos/Ndevu12/SAW_GUARD"), if signed { " signed" } else { "" });
        let answer = script.iter().find(|(at, ..)| *at == address);
        asked.borrow_mut().push(address);
        let (status, body) = answer.map_or((404, ""), |(_, status, body)| (*status, *body));
        Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
    };
    let pin = resolve_pin(&fetch, token, named);
    (pin, asked.into_inner())
}

fn locks_at(commit: &str) -> String {
    format!("/contents/locks?ref={commit}")
}

#[test]
fn the_release_is_asked_for_by_its_full_name_and_brings_the_newest_saw_it_locks() {
    let _sandbox = Isolated::new("gate-pin").unwrap();
    let (locks, earlier) = (locks_at(COMMIT), locks_at(EARLIER));
    let script = [LATEST, TAGGED, ("/commits/tags/v1.4.0", 422, "{}"), (locks.as_str(), 200, LOCKED), (earlier.as_str(), 200, r#"[{"name": "stayawakebot-0.19.0.txt"}]"#)];
    let latest = ReleasePin { commit: COMMIT.into(), tag: Some("v1.4.0".into()), scanner: "0.21.0".into() };
    assert_eq!(resolved(None, None, &script), (Ok(latest.clone()), vec!["/releases/latest".into(), "/commits/refs/tags/v1.4.0".into(), locks.clone()]));
    assert_eq!(resolved(Some("v1.4.0"), None, &script), (Ok(latest), vec!["/commits/refs/tags/v1.4.0".into(), locks.clone()]));
    assert_eq!(resolved(Some(EARLIER), None, &script), (Ok(ReleasePin { commit: EARLIER.into(), tag: None, scanner: "0.19.0".into() }), vec![earlier.clone()]));
    assert_eq!(resolved(Some("v9"), None, &script).0, Err(Unresolved::NoSuchRelease("v9".into())));
}

#[test]
fn a_release_without_a_lock_is_told_apart_from_an_answer_github_did_not_give() {
    let _sandbox = Isolated::new("gate-pin").unwrap();
    let locks = locks_at(COMMIT);
    for (status, body, why) in [(404, "{}", Unresolved::WithoutLock("v1.4.0".into())), (200, "[]", Unresolved::WithoutLock("v1.4.0".into())), (500, "", Unresolved::ScannerUnread), (200, "{}", Unresolved::ScannerUnread)] {
        assert_eq!(resolved(None, None, &[LATEST, TAGGED, (locks.as_str(), status, body)]).0, Err(why), "{status} {body}");
    }
    assert_eq!(resolved(Some(EARLIER), None, &[]).0, Err(Unresolved::WithoutLock("bbbbbbbbbbbb".into())));
}

#[test]
fn a_token_the_release_refuses_is_followed_by_a_read_without_one() {
    let _sandbox = Isolated::new("gate-pin").unwrap();
    let (locks, signed_locks) = (locks_at(COMMIT), format!("{} signed", locks_at(COMMIT)));
    let script = [
        ("/releases/latest signed", 403, "{}"), LATEST,
        ("/commits/refs/tags/v1.4.0 signed", 401, "{}"), TAGGED,
        (signed_locks.as_str(), 403, "{}"), (locks.as_str(), 200, LOCKED),
    ];
    let (pin, asked) = resolved(None, Some(TOKEN), &script);
    assert_eq!(pin.map(|pin| (pin.commit, pin.scanner)), Ok((COMMIT.into(), "0.21.0".into())));
    assert_eq!(asked, script.map(|(address, ..)| address));
}

#[test]
fn an_answer_that_names_no_tag_or_commit_resolves_nothing() {
    let _sandbox = Isolated::new("gate-pin").unwrap();
    let locks = locks_at(COMMIT);
    let tagged = |sha: &str| format!("{{\"sha\": \"{sha}\"}}");
    for sha in ["", "main", &COMMIT[..12], &format!("{COMMIT}\\n  run: x")] {
        let (_, asked) = resolved(None, None, &[LATEST, (TAGGED.0, 200, &tagged(sha)), (locks.as_str(), 200, LOCKED)]);
        assert_eq!(asked, ["/releases/latest", "/commits/refs/tags/v1.4.0"], "{sha}");
        assert_eq!(resolved(None, None, &[LATEST, (TAGGED.0, 200, &tagged(sha)), (locks.as_str(), 200, LOCKED)]).0, Err(Unresolved::NotFound), "{sha}");
    }
    for tag in ["v1 && x", "v1\\u001b[2K", "../../git/refs", "-v1"] {
        let (pin, asked) = resolved(None, None, &[("/releases/latest", 200, &format!("{{\"tag_name\": \"{tag}\"}}"))]);
        assert_eq!((pin, asked), (Err(Unresolved::NotFound), vec!["/releases/latest".to_string()]), "{tag}");
        assert_eq!(resolved(Some(tag), None, &[]), (Err(Unresolved::NoSuchRelease(tag.into())), Vec::new()), "{tag}");
    }
}

#[test]
fn a_release_the_operator_names_is_called_missing_only_when_github_says_it_has_none() {
    let _sandbox = Isolated::new("gate-pin-named").unwrap();
    let (missing, unanswered) = (Unresolved::NoSuchRelease("v1.4.0".into()), Unresolved::NamedUnanswered("v1.4.0".into()));
    let no_commit = r#"{"message": "No commit found for SHA: refs/tags/v1.4.0"}"#;
    let answers = [(422, no_commit, &missing), (404, "{}", &missing), (500, "{}", &unanswered), (200, "not json", &unanswered), (200, "[]", &unanswered), (200, r#"{"sha": "main"}"#, &unanswered)];
    for (status, body, why) in answers {
        assert_eq!(resolved(Some("v1.4.0"), None, &[(TAGGED.0, status, body)]).0, Err(why.clone()), "{status} {body}");
    }
    let signed = format!("{} signed", TAGGED.0);
    let (pin, asked) = resolved(Some("v1.4.0"), Some(TOKEN), &[(signed.as_str(), 401, "{}"), (TAGGED.0, 422, no_commit)]);
    assert_eq!((pin, asked), (Err(missing), vec![signed.clone(), TAGGED.0.to_string()]));
}
