//! Finds the credentials a Dockerfile keeps in its build variables: an `ARG` or `ENV` whose name
//! says it holds a password, secret, token or key.

use saw_utils::dockerfile::{Arguments, Dockerfile, KeyValue};

use crate::matchers::credential_names::CredentialNames;
use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding};
use crate::signatures::Signature;

/// One credential-named variable: its name, the line it first appears on, and how it is set.
struct CredentialVariable {
    name: String,
    line: usize,
    is_build_argument: bool,
    is_in_environment: bool,
}

impl CredentialVariable {
    /// Gives what the Dockerfile does with the variable, in words for a person.
    fn evidence(&self) -> String {
        let name = clipped(&self.name);
        match (self.is_build_argument, self.is_in_environment) {
            (true, true) => format!("{name} is passed as a build argument and kept in the image's environment"),
            (false, true) => format!("ENV {name} keeps a credential in the image's environment"),
            _ => format!("ARG {name} passes a credential as a build argument, which the image's history keeps"),
        }
    }
}

/// Tells whether an `ENV` value sets something, and not an empty value.
fn sets_a_value(raw_value: &str) -> bool {
    !matches!(raw_value.trim(), "" | "\"\"" | "''")
}

/// Gives the keys an `ENV` gives a value, each read with the variables in effect before it, as
/// BuildKit names the variable it sets.
fn environment_keys(dockerfile: &Dockerfile, place: usize, pairs: &[KeyValue]) -> Vec<(String, bool)> {
    let setting: Vec<&KeyValue> = pairs.iter().filter(|pair| sets_a_value(&pair.raw_value)).collect();
    let variables = setting.iter().any(|pair| pair.key.contains('$')).then(|| dockerfile.variables_before(place));
    let key_read = |key: &str| variables.as_ref().map_or_else(|| key.to_string(), |variables| variables.expand(key, dockerfile.escape).text);
    setting.iter().map(|pair| (key_read(&pair.key), false)).collect()
}

/// Finds each credential-named variable an `ARG` declares or an `ENV` sets, once per name.
pub fn findings(signature: &Signature, path: &FilePath, dockerfile: &Dockerfile) -> Vec<MatchedFinding> {
    let names = CredentialNames::listed_by(signature);
    let mut variables: Vec<CredentialVariable> = Vec::new();
    for (place, instruction) in dockerfile.instructions.iter().enumerate() {
        let set: Vec<(String, bool)> = match &instruction.arguments {
            Arguments::Declarations(declared) => declared.iter().map(|declaration| (declaration.name.clone(), true)).collect(),
            Arguments::Pairs(pairs) if instruction.is("ENV") => environment_keys(dockerfile, place, pairs),
            _ => continue,
        };
        for (name, is_build_argument) in set.into_iter().filter(|(name, _)| names.names_a_credential(name)) {
            let index = variables.iter().position(|seen| seen.name == name).unwrap_or_else(|| {
                variables.push(CredentialVariable { name: name.clone(), line: instruction.line, is_build_argument: false, is_in_environment: false });
                variables.len() - 1
            });
            let variable = &mut variables[index];
            variable.is_build_argument |= is_build_argument;
            variable.is_in_environment |= !is_build_argument;
        }
    }
    variables.iter().map(|variable| weakness_finding(signature, path, variable.evidence(), u64::try_from(variable.line).ok())).collect()
}
