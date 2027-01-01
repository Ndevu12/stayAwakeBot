//! A log call whose argument is a credential-named value is found once, with its line, in Java,
//! JavaScript and Python. A message that names the concept and writes no such value is not found.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::logged_credential::LoggedCredentialMatcher;
use saw_detect::signatures::load_signatures;
use support::memory_folder::folder;

/// Gives each finding the packaged log check makes in one file, as its line and evidence.
fn found(path: &str, text: &str) -> Vec<(u64, String)> {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let findings = LoggedCredentialMatcher.scan(&folder(&[(path, text)]), signatures.for_matcher("logged-credential")).expect("no error");
    findings
        .into_iter()
        .map(|matched| {
            assert_eq!(matched.finding.signature_id, "credential-written-to-log");
            assert!(matched.matched_text.is_none());
            let evidence = matched.finding.evidence.map(|text| text.as_str().unwrap_or_default().to_string()).unwrap_or_default();
            (matched.finding.line.unwrap_or(0), evidence)
        })
        .collect()
}

/// Gives the line of each finding the packaged log check makes in one file.
fn lines(path: &str, text: &str) -> Vec<u64> {
    found(path, text).into_iter().map(|(line, _)| line).collect()
}

#[test]
fn a_java_log_call_writing_a_credential_is_found_with_its_line() {
    let source = concat!(
        "class Mailer {\n",
        "  void send() {\n",
        "    log.info(\"SMTP Password: {}\", smtpPassword);\n",
        "    LOGGER.debug(\"AUTH TOKEN BEARER: {}\", authHeader);\n",
        "    System.out.println(\"user \" + user.getPassword());\n",
        "    logger.warn(\"key {}\", this.apiKey);\n",
        "    log.info(\"auth {}\", authorizationHeader, tokenValue);\n",
        "  }\n",
        "}\n",
    );
    let found = found("src/main/java/Mailer.java", source);
    assert_eq!(found.iter().map(|(line, _)| *line).collect::<Vec<_>>(), [3, 4, 5, 6, 7]);
    assert_eq!(found[0].1, "src/main/java/Mailer.java:3 — a log call writes smtpPassword (value never shown)");
    assert!(found[2].1.contains("user.getPassword") && !found[2].1.contains("user \""), "{found:?}");
}

#[test]
fn a_java_message_that_only_names_the_concept_is_not_found() {
    let calls = [
        "log.warn(\"Token expired\");",
        "log.error(\"Reset password failed: {}\", e.getMessage());",
        "log.info(\"token for {}\", tokenId);",
        "log.debug(\"{} {} {}\", tokenExpiry, passwordLength, tokenType);",
        "log.info(\"len {}\", token.length());",
        "log.info(\"set {}\", token != null);",
        "log.info(\"blank {}\", StringUtils.isBlank(password));",
        "log.info(\"url {} name {}\", authorizationUrl, secretName);",
        "log.info(\"{}\", tokenService.status());",
        "log.info(\"masked {}\", mask(password));",
        "log.info(\"tries {}\", company.getAuthorizationProvisioningAttempts());",
        "log.info(\"hash {}\", user.passwordEncoder);",
    ];
    for call in calls {
        assert_eq!(lines("src/Auth.java", call), Vec::<u64>::new(), "{call}");
    }
}

#[test]
fn a_javascript_log_call_writing_a_credential_is_found() {
    let source = concat!(
        "console.log(`token: ${accessToken}`);\n",
        "logger.info({ apiKey });\n",
        "this.logger.error('auth', req.headers.authorization);\n",
        "console.debug(\"Bearer token missing\");\n",
        "console.log(tokenCount, user.passwordResetUrl);\n",
        "console.warn(`expired ${tokenExpiresAt}`);\n",
        "console.info(typeof secret);\n",
    );
    assert_eq!(lines("web/src/auth.ts", source), [1, 2, 3]);
    assert_eq!(lines("web/dist/auth.min.js", "console.log(accessToken);\n"), Vec::<u64>::new());
}

#[test]
fn a_python_log_call_writing_a_credential_is_found() {
    let source = concat!(
        "logging.info(\"secret=%s\", client_secret)\n",
        "print(f\"password: {db_password}\")\n",
        "self.logger.warning(\"key %s\", API_KEY)\n",
        "logger.info(\"password changed for %s\", user_name)\n",
        "print(len(api_key))\n",
        "print(\"Token expired\")\n",
        "print(f\"{{token}} is a word\")\n",
        "logging.debug(\"set: %s\", token is None)\n",
    );
    assert_eq!(lines("app/auth.py", source), [1, 2, 3]);
}

#[test]
fn a_call_over_several_lines_is_one_finding_at_its_first_line() {
    let source = "x = 1\nlog.info(\n    \"pw {} {}\",\n    password,\n    secretToken\n);\n";
    assert_eq!(lines("src/A.java", source), [2]);
}

#[test]
fn the_evidence_names_the_identifier_and_never_a_value() {
    let source = "log.info(\"pw is hunter2-literal {}\", dbPassword);\n";
    let found = found("src/A.java", source);
    assert_eq!(found.len(), 1);
    assert!(found[0].1.contains("dbPassword") && !found[0].1.contains("hunter2"), "{found:?}");
}

#[test]
fn a_file_of_another_language_or_an_installed_library_is_left_alone() {
    assert_eq!(lines("lib/auth.rb", "logger.info(password)\n"), Vec::<u64>::new());
    assert_eq!(lines(".venv/lib/python3.12/site-packages/pkg/auth.py", "print(password)\n"), Vec::<u64>::new());
    assert_eq!(lines("pkg/auth.py", "print(password)\n"), [1]);
}
