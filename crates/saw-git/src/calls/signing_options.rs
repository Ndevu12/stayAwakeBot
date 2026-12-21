//! The settings a call that makes a commit signs it with, given before its subcommand.

const SETTING_OPTION: &str = "-c";
const SIGNING_SETTINGS: [&str; 9] = [
    "commit.gpgsign", "user.signingkey", "gpg.format", "gpg.program", "gpg.openpgp.program", "gpg.x509.program", "gpg.ssh.program",
    "gpg.ssh.defaultkeycommand", "gpg.ssh.allowedsignersfile",
];

/// Give the reason options are not each `-c` with a signing setting, or None when they are.
pub fn refusal(options: &[String]) -> Option<&'static str> {
    let mut given = options.iter();
    while let Some(option) = given.next() {
        if option != SETTING_OPTION {
            return Some("an option given to sign the commit is not a setting");
        }
        let Some((key, _)) = given.next().and_then(|setting| setting.split_once('=')) else { return Some("a signing setting is missing its value") };
        if !SIGNING_SETTINGS.contains(&key.to_ascii_lowercase().as_str()) {
            return Some("a setting given to sign the commit is not a signing setting");
        }
    }
    None
}
