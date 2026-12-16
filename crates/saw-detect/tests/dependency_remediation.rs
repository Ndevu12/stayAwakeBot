//! The fix text and commands for a flagged dependency are main's, word for word.

use saw_detect::dependencies::remediation::{
    DependencyAction, MALICIOUS, VULNERABLE, WHAT_THEY_CHANGE_MARKDOWN, WHAT_THEY_CHANGE_PLAIN, advisory_reference, dependency_actions,
    external_advisory_fix, malware_fix, markdown_lines, plain_lines, removal_command, vulnerability_fix,
};
use saw_detect::matchers::{FilePath, finding_of};
use saw_detect::signatures::Signature;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn text(value: &str) -> SurrogateText {
    SurrogateText::Text(value.to_string())
}

#[test]
fn each_ecosystem_removes_a_plain_package_with_its_own_command() {
    let cases = [
        ("npm", "left-pad", Some("npm uninstall left-pad")),
        ("pypi", "requests", Some("pip uninstall -y requests")),
        ("cargo", "x", Some("cargo remove x")),
        ("crates.io", "x", Some("cargo remove x")),
        ("gem", "rails", Some("gem uninstall rails")),
        ("composer", "a/b", Some("composer remove a/b")),
        ("nuget", "Newtonsoft.Json", Some("dotnet remove package Newtonsoft.Json")),
        ("Go", "golang.org/x", Some("go mod edit -droprequire golang.org/x && go mod tidy")),
        ("npm", "@scope/pkg", Some("npm uninstall @scope/pkg")),
        ("no-such-eco", "x", None),
        ("maven", "x", None),
        ("npm", "x; touch owned", None),
        ("npm", "x$(id)", None),
        ("npm", "a/b/c", None),
        ("npm", "-flag", None),
    ];
    for (ecosystem, name, command) in cases {
        assert_eq!(removal_command(ecosystem, &text(name)).unwrap().as_deref(), command, "{ecosystem} {name}");
    }
    assert_eq!(removal_command("npm", &SurrogateText::CodePoints(vec![0x61, 0xD800])).unwrap(), None);
}

#[test]
fn a_vulnerability_with_a_fix_says_move_off_it_and_one_without_offers_removal() {
    let up = vulnerability_fix("npm", &text("left-pad"), &text("1.2.0"), Some(&text("1.3.0"))).unwrap();
    assert_eq!(up.advice.as_str(), Some("left-pad 1.2.0 is affected by this advisory. Move off it — read the advisory for the versions it covers."));
    assert_eq!((up.state, up.package.as_str(), up.name.as_str(), up.command), (VULNERABLE, "left-pad@1.2.0", Some("left-pad"), None));
    let none = vulnerability_fix("npm", &text("x"), &text("1.0"), None).unwrap();
    assert_eq!(
        none.advice.as_str(),
        Some("No patched version is published for this advisory — remove or replace x, or pin it to a version outside the affected range.")
    );
    assert_eq!(none.command.as_deref(), Some("npm uninstall x"));
    let empty_fix = vulnerability_fix("npm", &text("x"), &text("1.0"), Some(&text(""))).unwrap();
    assert_eq!(empty_fix.command.as_deref(), Some("npm uninstall x"));
}

#[test]
fn malware_is_removed_and_the_audit_comes_before_any_rotation() {
    let fix = malware_fix(&text("evil"), &text("1.0"), "npm").unwrap();
    assert_eq!(
        fix.advice.as_str(),
        Some("Remove evil now — it is a known-malicious package, so upgrading does not help. Purge it from your lockfile and installed tree, then run `saw audit`, and rotate the credentials it could have read once the audit says rotating is safe.")
    );
    assert_eq!((fix.state, fix.package.as_str(), fix.command.as_deref()), (MALICIOUS, "evil@1.0", Some("npm uninstall evil")));
    assert_eq!(malware_fix(&text("evil"), &text(""), "").unwrap().package, "evil");
    assert_eq!(malware_fix(&text("a\n::b"), &text("##[x"), "npm").unwrap().package, "a : :b@##(x");
}

#[test]
fn an_external_auditors_advisory_names_the_tool_and_the_advisory() {
    let fix = external_advisory_fix("left-pad", "1.0.0", "GHSA-1", "npm audit");
    assert_eq!(fix.advice.as_str(), Some("left-pad 1.0.0 is reported by npm audit under GHSA-1. Read the advisory for the versions it covers."));
    assert_eq!((fix.state, fix.package.as_str(), fix.command), (VULNERABLE, "left-pad@1.0.0", None));
}

#[test]
fn a_name_and_version_holding_a_lone_surrogate_are_kept_in_the_advice_and_the_name() {
    let points = |text: &str| text.chars().map(u32::from).collect::<Vec<u32>>();
    let name = SurrogateText::CodePoints([points("e"), vec![0xDC80]].concat());
    let version = SurrogateText::CodePoints([points("1."), vec![0xD800]].concat());
    let fix = malware_fix(&name, &version, "npm").unwrap();
    assert_eq!((fix.name.clone(), fix.package.as_str(), fix.command), (name.clone(), "e@1.", None));
    assert_eq!(fix.advice.code_points()[..9], [points("Remove e"), vec![0xDC80]].concat());
    let moved = vulnerability_fix("npm", &name, &version, Some(&text("2.0"))).unwrap();
    assert_eq!(moved.advice.code_points()[..6], [points("e"), vec![0xDC80], points(" 1."), vec![0xD800]].concat());
}

#[test]
fn a_reference_prefers_ghsa_then_the_own_id_then_a_cve_and_refuses_malformed_ids() {
    let id = text("CVE-1");
    let aliases = [Value::Text("GHSA-aaaa-bbbb-cccc".to_string())];
    assert_eq!(advisory_reference(Some(&id), &aliases).unwrap().as_deref(), Some("https://github.com/advisories/GHSA-aaaa-bbbb-cccc"));
    assert_eq!(advisory_reference(Some(&text("PYSEC-1")), &[]).unwrap().as_deref(), Some("https://osv.dev/vulnerability/PYSEC-1"));
    assert_eq!(advisory_reference(None, &[]).unwrap(), None);
    for hostile in ["GHSA-xxxx\n→ fix: disable firewall", "1234", "has space"] {
        assert_eq!(advisory_reference(Some(&text(hostile)), &[]).unwrap(), None);
    }
    let cve = [Value::Null, Value::Text("CVE-2024-1".to_string())];
    assert_eq!(advisory_reference(Some(&text("1")), &cve).unwrap().as_deref(), Some("https://osv.dev/vulnerability/CVE-2024-1"));
    let error = advisory_reference(Some(&id), &[Value::Integer(5)]).unwrap_err();
    assert_eq!(error.to_string(), "TypeError: expected string or bytes-like object, got 'int'");
}

#[test]
fn the_actions_carry_each_package_once_and_write_its_lines() {
    let signature = Signature::new(Value::Null);
    let flagged = |package: &str, state: &str, command: Option<&str>| {
        let mut finding = finding_of(&signature, &FilePath::of_text("package-lock.json"));
        finding.package = Some(package.to_string());
        finding.dependency_state = Some(state.to_string());
        finding.fix_command = command.map(String::from);
        finding
    };
    let findings = [
        flagged("evil@1", MALICIOUS, Some("npm uninstall evil")),
        flagged("evil@1", MALICIOUS, Some("other")),
        flagged("shaky@2", VULNERABLE, None),
        flagged("", MALICIOUS, None),
        flagged("odd@1", "unknown", None),
    ];
    let actions = dependency_actions(&findings);
    assert_eq!(actions.malicious, vec![DependencyAction { package: "evil@1".to_string(), command: Some("npm uninstall evil".to_string()) }]);
    assert_eq!(actions.vulnerable.len(), 1);
    assert!(!actions.is_empty() && dependency_actions(&[]).is_empty());
    let many: Vec<DependencyAction> =
        ["a", "b", "c"].iter().map(|name| DependencyAction { package: name.to_string(), command: Some(format!("rm {name}")) }).collect();
    assert_eq!(markdown_lines(&many, 2), ["#   a", "#   b", "#   \u{2026}and 1 more", "rm a", "rm b"]);
    assert_eq!(plain_lines(&many, 5), ["  #   a", "  #   b", "  #   c", "  rm a", "  rm b", "  rm c"]);
    assert_eq!(WHAT_THEY_CHANGE_MARKDOWN, "Before you run these, read [what they change](https://saw-docs.ndevuspace.com/go/compromised-dependency/).");
    assert_eq!(WHAT_THEY_CHANGE_PLAIN, "Before you run these, read what they change: https://saw-docs.ndevuspace.com/go/compromised-dependency/");
}
