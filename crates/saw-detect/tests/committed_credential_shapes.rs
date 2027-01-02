//! A credential committed in a file's text is found in each shape its signature states, an example
//! value is not, and no finding shows the value.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::credential_shape::CredentialShapeMatcher;
use saw_detect::signatures::load_signatures;
use support::memory_folder::folder;

const MIXED: &[u8] = b"Q7mZ2kR9vT4pX8nB3wL6hJ5cF1gD0sY";
const UPPER: &[u8] = b"Q7MZ2KR9VT4PX8NB3WL6HJ5CF1GD0SY";

/// Gives a made-up value of a length, drawn from an alphabet with no example word in it.
fn made_up(alphabet: &[u8], length: usize) -> String {
    (0..length).map(|at| alphabet[(at * 7 + 3) % alphabet.len()] as char).collect()
}

/// Gives each finding the packaged credential shapes make in a folder: signature, line, evidence.
fn found(files: &[(&str, &str)]) -> Vec<(String, u64, String)> {
    let signatures = load_signatures(None).expect("the packaged database loads");
    let findings = CredentialShapeMatcher.scan(&folder(files), signatures.for_matcher("credential-shape")).expect("no error");
    findings
        .into_iter()
        .map(|matched| {
            let evidence = matched.finding.evidence.map(|text| text.as_str().unwrap_or_default().to_string()).unwrap_or_default();
            assert!(matched.matched_text.is_none());
            (matched.finding.signature_id, matched.finding.line.unwrap_or(0), evidence)
        })
        .collect()
}

/// Gives the signature of each finding the packaged credential shapes make in one file.
fn ids(path: &str, text: &str) -> Vec<String> {
    found(&[(path, text)]).into_iter().map(|(id, _, _)| id).collect()
}

/// Gives a private-key block of a kind, its body made up.
fn private_key(kind: &str, body: &str) -> String {
    private_key_block(kind, "", &[body, body])
}

/// Gives a private-key block of a kind, each line after its first indented, its body made up.
fn private_key_block(kind: &str, indent: &str, body_lines: &[&str]) -> String {
    let (begin, end) = (format!("-----BEGIN {kind}PRIV"), format!("-----END {kind}PRIV"));
    let body: String = body_lines.iter().map(|line| format!("{indent}{line}\n")).collect();
    format!("{begin}ATE KEY-----\n{body}{indent}{end}ATE KEY-----\n")
}

/// Gives a signed JWT, its three parts made up.
fn jwt(signature: &str) -> String {
    format!("ey{}.ey{}.{signature}", format!("J{}", made_up(MIXED, 20)), format!("J{}", made_up(MIXED, 30)))
}

#[test]
fn each_provider_token_shape_is_found_and_its_value_is_never_shown() {
    let cases = [
        ("committed-aws-access-key", format!("AK{}", "IA") + &made_up(UPPER, 16)),
        ("committed-github-token", format!("gh{}", "p_") + &made_up(MIXED, 36)),
        ("committed-github-token", format!("github{}", "_pat_") + &made_up(MIXED, 22) + "_" + &made_up(MIXED, 59)),
        ("committed-slack-token", format!("xo{}", "xb-") + "123456789012-" + &made_up(MIXED, 24)),
        ("committed-stripe-live-key", format!("sk{}", "_live_") + &made_up(MIXED, 24)),
        ("committed-google-api-key", format!("AI{}", "za") + &made_up(MIXED, 35)),
    ];
    for (expected, token) in cases {
        let found = found(&[("deploy/settings.txt", &format!("# settings\nkey = \"{token}\"\n"))]);
        assert_eq!(found.len(), 1, "{expected}: {found:?}");
        let (id, line, evidence) = &found[0];
        assert_eq!((id.as_str(), *line), (expected, 2));
        assert!(evidence.starts_with("deploy/settings.txt:2 — ") && evidence.ends_with("(value redacted)"), "{evidence}");
        assert!(!evidence.contains(&token[token.len() - 12..]), "{evidence}");
    }
}

#[test]
fn a_known_example_or_one_repeated_character_is_no_provider_token() {
    let examples = [
        "AKIAIOSFODNN7EXAMPLE".to_string(),
        format!("gh{}", "p_") + &"a".repeat(36),
        "xoxb-not-a-real-token-at-all".to_string(),
        format!("sk{}", "_test_") + &made_up(MIXED, 24),
        format!("sk{}", "_live_") + "dummy" + &made_up(MIXED, 20),
        format!("AI{}", "za") + &"x".repeat(35),
        format!("gh{}", "p_") + &made_up(MIXED, 20),
    ];
    for example in examples {
        assert_eq!(ids("config/app.txt", &format!("token: {example}\n")), Vec::<String>::new(), "{example}");
    }
}

/// Gives a made-up value in the shape of a legacy npm token, a UUID.
fn made_up_uuid() -> String {
    let hex = b"0123456789abcdef";
    [8, 4, 4, 4, 12].iter().enumerate().map(|(part, length)| made_up(&hex[part..], *length)).collect::<Vec<_>>().join("-")
}

#[test]
fn each_package_registry_token_shape_is_found_and_its_value_is_never_shown() {
    let base64url = b"Q7mZ2kR9vT4pX8nB3wL6hJ5cF1gD0sY-_";
    let pypi_prefix = format!("py{}", "pi-AgEIcHlwaS5vcmc");
    let cases = [
        ("committed-npm-token", format!("np{}", "m_") + &made_up(MIXED, 36)),
        ("committed-pypi-token", pypi_prefix + &made_up(base64url, 150)),
        ("committed-docker-hub-token", format!("dckr{}", "_pat_") + &made_up(MIXED, 20) + "_" + &made_up(UPPER, 6)),
        ("committed-docker-hub-token", format!("dckr{}", "_oat_") + &made_up(MIXED, 27)),
        ("committed-docker-hub-token", format!("dckr{}", "_pat_") + &made_up(MIXED, 13) + "-" + &made_up(MIXED, 13)),
        ("committed-gitlab-token", format!("gl{}", "pat-") + &made_up(MIXED, 12) + "-" + &made_up(UPPER, 7)),
        ("committed-gitlab-token", format!("acme-gl{}", "pat-") + &made_up(MIXED, 20)),
        ("committed-gitlab-token", format!("gl{}", "pat-") + &made_up(MIXED, 31) + ".01." + &made_up(b"q7mz2kr9vt4px8nb", 9)),
        ("committed-gitlab-token", format!("gl{}", "pat-") + &made_up(base64url, 120) + "." + &made_up(b"q7mz2kr9vt4px8nb", 9)),
    ];
    for (case, (expected, token)) in cases.iter().enumerate() {
        let found = found(&[("deploy/docker-compose.yml", &format!("services:\n  REGISTRY_TOKEN: {token}\n"))]);
        assert_eq!(found.iter().map(|(id, line, _)| (id.as_str(), *line)).collect::<Vec<_>>(), [(*expected, 2)], "case {case}");
        let evidence = &found[0].2;
        assert!(evidence.starts_with("deploy/docker-compose.yml:2 — ") && evidence.ends_with("(value redacted)"), "case {case}");
        assert!(!evidence.contains(&token[token.len() - 12..]), "case {case}");
    }
}

#[test]
fn a_package_registry_example_or_misshapen_value_is_no_token() {
    let pypi_prefix = format!("py{}", "pi-AgEIcHlwaS5vcmc");
    let quiet = [
        format!("np{}", "m_") + "Example" + &made_up(MIXED, 29),
        format!("np{}", "m_") + &made_up(MIXED, 35),
        pypi_prefix.clone() + "Dummy" + &made_up(MIXED, 80),
        pypi_prefix + &"A".repeat(120),
        format!("dckr{}", "_pat_") + "Placeholder" + &made_up(MIXED, 16),
        format!("dckr{}", "_pat_") + &made_up(MIXED, 26),
        format!("gl{}", "pat-") + &"x".repeat(20),
        format!("gl{}", "pat-") + &made_up(MIXED, 24),
    ];
    for (case, value) in quiet.iter().enumerate() {
        assert_eq!(ids("config/app.txt", &format!("token: {value}\n")), Vec::<String>::new(), "case {case}");
    }
}

#[test]
fn a_registry_auth_token_is_found_only_as_a_literal_setting() {
    let token = made_up_uuid();
    let npmrc = format!("registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_auth{}={token}\n", "Token");
    let found = found(&[(".npmrc", &npmrc)]);
    assert_eq!(found.iter().map(|(id, line, _)| (id.as_str(), *line)).collect::<Vec<_>>(), [("committed-registry-auth-token", 2)]);
    assert!(found[0].2.contains("_authToken holds a package registry token") && !found[0].2.contains(&token[..13]), "case 0");
    let yarnrc = format!("\"//registry.yarnpkg.com/:_auth{}\" \"{token}\"\n", "Token");
    assert_eq!(ids(".yarnrc", &yarnrc), ["committed-registry-auth-token"], "case 1");
    let quiet = [
        "//registry.npmjs.org/:_authToken=${NPM_TOKEN}".to_string(),
        "//registry.npmjs.org/:_authToken=\"${NPM_TOKEN}\"".to_string(),
        "//registry.npmjs.org/:_authToken=$NPM_TOKEN".to_string(),
        "//registry.npmjs.org/:_authToken=YOUR_NPM_AUTH_TOKEN_HERE".to_string(),
        "//registry.npmjs.org/:_authToken=00000000-0000-0000-0000-000000000000".to_string(),
        format!("//registry.npmjs.org/:_authToken={}${{SUFFIX}}", &token[..24]),
    ];
    for (case, line) in quiet.iter().enumerate() {
        assert_eq!(ids(".npmrc", &format!("{line}\n")), Vec::<String>::new(), "case {}", case + 2);
    }
}

#[test]
fn a_private_key_block_is_found_only_with_its_key_material() {
    let body = made_up(MIXED, 64);
    for kind in ["", "RSA ", "OPENSSH ", "EC "] {
        assert_eq!(ids("certs/server.key", &private_key(kind, &body)), ["committed-private-key"]);
    }
    let escaped = private_key("", &body).replace('\n', "\\n");
    assert_eq!(ids("service-account.json", &format!("{{\"private_key\": \"{escaped}\"}}")), ["committed-private-key"]);
    let found = found(&[("certs/server.key", &private_key("", &body))]);
    assert!(!found[0].2.contains(&body[..16]), "{found:?}");
    assert_eq!(ids("docs/keys.md", &private_key("", "...")), Vec::<String>::new());
    assert_eq!(ids("docs/keys.md", &private_key("", &"A".repeat(64))), Vec::<String>::new());
}

#[test]
fn a_private_key_block_indented_or_of_one_body_line_is_found() {
    let body = made_up(MIXED, 64);
    let one_line = private_key_block("", "", &[&body]);
    let found_cases = [
        ("deploy/values.yaml", format!("tls:\n  key: |\n    {}", private_key_block("", "    ", &[&body, &body]))),
        ("deploy/values.yaml", format!("tls:\n  key: |\n    {}", private_key_block("", "    ", &[&body]))),
        ("certs/ed25519.key", one_line.clone()),
        ("service-account.json", format!("{{\"private_key\": \"{}\"}}", one_line.replace('\n', "\\n"))),
    ];
    for (case, (path, text)) in found_cases.iter().enumerate() {
        assert_eq!(ids(path, text), ["committed-private-key"], "case {case}");
    }
    let repeated = "A".repeat(64);
    let quiet = [private_key_block("", "    ", &["..."]), private_key_block("", "", &[&repeated]), private_key_block("", "  ", &[&repeated, &repeated])];
    for (case, text) in quiet.iter().enumerate() {
        assert_eq!(ids("docs/keys.md", text), Vec::<String>::new(), "case {}", case + found_cases.len());
    }
}

#[test]
fn an_app_password_is_found_inside_its_mail_section_only() {
    let spaced = ["qwkz", "mvbt", "rplj", "hdns"].join(" ");
    let inside = format!("spring:\n  mail:\n    host: smtp.domain.invalid\n    password: {spaced}\n");
    let found = found(&[("src/main/resources/application.yml", &inside)]);
    assert_eq!(found.iter().map(|(id, line, _)| (id.as_str(), *line)).collect::<Vec<_>>(), [("committed-app-password", 4)], "case 0");
    let sibling = format!("spring:\n  mail:\n    host: smtp.domain.invalid\n  datasource:\n    password: {spaced}\n");
    assert_eq!(ids("src/main/resources/application.yml", &sibling), Vec::<String>::new(), "case 1");
    let nested = format!("{{\"mail\": {{\n  \"password\": \"{spaced}\"\n}}}}\n");
    assert_eq!(ids("config/app.json", &nested), ["committed-app-password"], "case 2");
}

#[test]
fn an_example_word_inside_a_token_s_random_text_keeps_it_a_token() {
    for (case, word) in ["test", "fake", "your", "sample", "dummy"].iter().enumerate() {
        let token = format!("gh{}", "p_") + &made_up(MIXED, 16) + "k" + word + "q" + &made_up(MIXED, 16);
        assert_eq!(ids("deploy/settings.txt", &format!("key = \"{token}\"\n")), ["committed-github-token"], "case {case}");
    }
    let quiet = [
        format!("gh{}", "p_") + &made_up(MIXED, 16) + "_test_" + &made_up(MIXED, 16),
        format!("gh{}", "p_") + "Your" + "Token" + &made_up(MIXED, 30),
        format!("gh{}", "p_") + &made_up(MIXED, 20) + "7" + "FAKE" + "9" + &made_up(MIXED, 16),
    ];
    for (case, token) in quiet.iter().enumerate() {
        assert_eq!(ids("deploy/settings.txt", &format!("key = \"{token}\"\n")), Vec::<String>::new(), "case {}", case + 5);
    }
}

#[test]
fn an_app_password_is_found_under_a_mail_password_key_only() {
    let password = ["qwkz", "mvbt", "rplj", "hdns"];
    let spaced = password.join(" ");
    let found = found(&[("src/main/resources/application.yml", &format!("spring:\n  mail:\n    password: {spaced}\n"))]);
    assert_eq!(found.iter().map(|(id, line, _)| (id.as_str(), *line)).collect::<Vec<_>>(), [("committed-app-password", 3)]);
    assert!(found[0].2.contains("password holds an app password") && !found[0].2.contains("rplj"), "{found:?}");
    assert_eq!(ids("app.properties", &format!("spring.mail.password={}\n", password.concat())), ["committed-app-password"]);
    assert_eq!(ids(".env", &format!("SMTP_PASS=\"{spaced}\"\n")), ["committed-app-password"]);
    assert_eq!(ids("app.properties", &format!("spring.datasource.password={spaced}\n")), Vec::<String>::new());
    assert_eq!(ids("app.properties", "spring.mail.password=xxxx xxxx xxxx xxxx\n"), Vec::<String>::new());
    assert_eq!(ids("app.properties", &format!("spring.mail.password={}\n", ["aaaa", "bbbb", "aaaa", "bbbb"].join(" "))), Vec::<String>::new());
    assert_eq!(ids("application.yml", &format!("password: ${{SPRING_MAIL_PASSWORD:{spaced}}}\n")), Vec::<String>::new());
}

#[test]
fn a_signed_jwt_is_found_in_a_test_plan_collection_or_fixture_only() {
    let token = jwt(&made_up(MIXED, 43));
    let header = format!("<stringProp name=\"Header.value\">Bearer {token}</stringProp>\n");
    for path in ["load/checkout.jmx", "api.postman_collection.json", "test/fixtures/session.json", "src/__fixtures__/auth.ts"] {
        assert_eq!(ids(path, &header), ["committed-jwt-in-test-plan"], "{path}");
    }
    assert!(!found(&[("load/checkout.jmx", &header)])[0].2.contains(&token[..20]));
    assert_eq!(ids("src/auth/session.ts", &header), Vec::<String>::new());
    assert_eq!(ids("load/checkout.jmx", &format!("Bearer {}\n", jwt("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"))), Vec::<String>::new());
    assert_eq!(ids("load/checkout.jmx", &format!("Bearer {}\n", jwt(""))), Vec::<String>::new());
}

#[test]
fn a_high_entropy_value_is_found_under_a_jwt_secret_or_signing_key_only() {
    let secret = made_up(b"Q7mZ2kR9vT4pX8nB3wL6hJ5cF1gD0sY+/", 44);
    let found = found(&[("config/application.yml", &format!("app:\n  jwt:\n    secret: \"{secret}\"\n"))]);
    assert_eq!(found.iter().map(|(id, line, _)| (id.as_str(), *line)).collect::<Vec<_>>(), [("committed-signing-secret", 3)]);
    assert!(found[0].2.contains("secret holds a high-entropy secret") && !found[0].2.contains(&secret[..12]), "{found:?}");
    for (case, line) in [format!("JWT_SIGNING_KEY={secret}"), format!("signingKey: '{secret}'"), format!("CLIENT_SECRET = \"{secret}\"")].iter().enumerate() {
        assert_eq!(ids("settings.env", line), ["committed-signing-secret"], "case {case}");
    }
    let hex = "0123456789abcdef".repeat(4);
    let quiet = [
        format!("api_base: {secret}"),
        format!("jwt.secret: {hex}"),
        format!("jwt.secret: {}", "a".repeat(44)),
        format!("jwt.secret: changeme{}", made_up(MIXED, 30)),
        format!("jwt.secret: ${{APP_JWT_SECRET:{secret}}}"),
        "jwt.secret: ${APP_JWT_SECRET}".to_string(),
    ];
    for (case, line) in quiet.iter().enumerate() {
        assert_eq!(ids("config/application.yml", line), Vec::<String>::new(), "case {case}");
    }
}

#[test]
fn a_credential_in_an_installed_library_folder_is_left_alone() {
    let token = format!("gh{}", "p_") + &made_up(MIXED, 36);
    assert_eq!(ids(".venv/lib/python3.12/site-packages/pkg/conf.py", &format!("T = '{token}'\n")), Vec::<String>::new());
    assert_eq!(ids("src/conf.py", &format!("T = '{token}'\n")), ["committed-github-token"]);
}
