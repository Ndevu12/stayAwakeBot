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

#[test]
fn a_log_call_in_a_comment_or_a_string_is_not_found() {
    let quiet = [
        ("web/a.js", "// console.log(password);\n"),
        ("web/a.js", "const example = \"console.log(password)\";\n"),
        ("web/a.js", "/* console.log(token);\n */\n"),
        ("src/A.java", "String usage = \"log.info(token)\"; // log.warn(secret);\n"),
        ("app/a.py", "# print(password)\n"),
        ("app/a.py", "\"\"\"\nprint(password)\n\"\"\"\n"),
    ];
    for (case, (path, source)) in quiet.iter().enumerate() {
        assert_eq!(lines(path, source), Vec::<u64>::new(), "case {case}");
    }
    let found = [
        ("web/a.js", "/* a\n b */ console.log(password);\n", 2),
        ("web/a.js", "console.log(this.#secret);\n", 1),
        ("app/a.py", "print(total // 2, password)\n", 1),
        ("src/A.java", "String s = \"//\"; log.info(\"{}\", token);\n", 1),
    ];
    for (case, (path, source, line)) in found.iter().enumerate() {
        assert_eq!(lines(path, source), [*line], "case {}", case + quiet.len());
    }
}

#[test]
fn a_comment_inside_a_call_neither_ends_it_nor_is_read() {
    assert_eq!(lines("web/a.js", "console.log(/* ) */ password);\n"), [1], "case 0");
    assert_eq!(lines("app/a.py", "print(  # )\n    password)\n"), [1], "case 1");
    let quiet = ["console.log(/* password */ \"ok\");\n", "console.log(\"ok\", // token\n  count);\n"];
    for (case, source) in quiet.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), Vec::<u64>::new(), "case {}", case + 2);
    }
    assert_eq!(lines("src/A.java", "log.info(\"n {}\", /* token */ count);\n"), Vec::<u64>::new(), "case 4");
}

#[test]
fn a_string_literal_inside_an_interpolation_never_reaches_the_evidence() {
    let literal = ["shown", "password"].join("_");
    assert_eq!(lines("web/a.ts", &format!("console.log(`${{\"{literal}\"}}`);\n")), Vec::<u64>::new(), "case 0");
    assert_eq!(lines("app/a.py", &format!("print(f\"{{'{literal}'}}\")\n")), Vec::<u64>::new(), "case 1");
    let mixed = found("web/a.ts", &format!("console.log(`${{\"}}\" + \"{literal}\" + dbPassword}}`);\n"));
    assert_eq!(mixed.len(), 1, "case 2");
    assert!(mixed[0].1.contains("writes dbPassword (value") && !mixed[0].1.contains(&literal), "case 2");
}

#[test]
fn a_comparison_hides_only_the_value_it_compares() {
    let leaking = ["console.log(token != null ? token : null);", "console.log(`${user != null} ${password}`);", "console.log(token === undefined || password);"];
    for (case, source) in leaking.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), [1], "case {case}");
    }
    let quiet = ["console.log(null !== token);", "console.log((token) != null);", "console.log(`${token == null}`);"];
    for (case, source) in quiet.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), Vec::<u64>::new(), "case {}", case + leaking.len());
    }
}

#[test]
fn a_value_hiding_call_hides_its_arguments_wherever_it_stands_in_a_chain() {
    let quiet = ["console.log(mask(password).toString());", "console.log(redact(token).trim().length);", "console.log(Utils.mask(secret).value);"];
    for (case, source) in quiet.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), Vec::<u64>::new(), "case {case}");
    }
    assert_eq!(lines("web/a.js", "console.log(mask(password) + token);"), [1], "case 3");
    assert_eq!(lines("web/a.js", "console.log(mask(user).concat(password));"), [1], "case 4");
}

#[test]
fn an_object_property_name_is_no_value_and_what_follows_its_colon_is_read() {
    let quiet = ["console.log({password: \"set\"});", "console.log({ password: redact(password) });", "console.log({ token: tokenCount });"];
    for (case, source) in quiet.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), Vec::<u64>::new(), "case {case}");
    }
    let leaking = ["console.log({password});", "console.log({ user, password: password });", "console.log({ ok: flag ? token : null });"];
    for (case, source) in leaking.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), [1], "case {}", case + quiet.len());
    }
}

#[test]
fn a_name_that_only_chooses_between_two_values_or_goes_into_a_hash_is_no_value() {
    let quiet = [
        "console.log(token ? \"set\" : \"unset\");",
        "console.log({ sum: event.urlToken ? sha256Hex(event.urlToken) : null });",
        "console.log(hmac(key, secret));",
    ];
    for (case, source) in quiet.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), Vec::<u64>::new(), "case {case}");
    }
    let leaking = ["console.log(token ? token : \"none\");", "console.log(token ?? \"none\");", "console.log(session?.token);"];
    for (case, source) in leaking.iter().enumerate() {
        assert_eq!(lines("web/a.js", source), [1], "case {}", case + quiet.len());
    }
}
