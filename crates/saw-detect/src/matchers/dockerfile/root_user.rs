//! Finds a Dockerfile whose final image runs its command as root: no `USER` in effect, or a final
//! `USER root` or `USER 0`.

use saw_utils::dockerfile::{Arguments, Dockerfile, Instruction, Stage, UserInEffect};

use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding};
use crate::signatures::Signature;

/// Tells whether a stage, or an earlier stage it builds on, sets the command the image runs, itself
/// or by a trigger its base stage defers to it.
fn sets_a_command(dockerfile: &Dockerfile, stage: &Stage) -> bool {
    let is_a_command = |instruction: &Instruction| instruction.is("CMD") || instruction.is("ENTRYPOINT");
    let mut next = Some(stage);
    while let Some(found) = next {
        if dockerfile.stage_instructions(found).iter().any(is_a_command) || dockerfile.inherited_triggers(found).any(is_a_command) {
            return true;
        }
        next = found.base_stage.and_then(|base| dockerfile.stages.get(base));
    }
    false
}

/// Tells whether a base image's name or tag holds a part the signature lists for images run by another user.
fn base_names_a_user(signature: &Signature, image: &str) -> bool {
    let lowered = image.to_ascii_lowercase();
    signature.fields().listed_names("base_images_that_set_a_user").unwrap_or_default().iter().any(|part| lowered.contains(&part.to_ascii_lowercase()))
}

/// Gives the user a `USER` instruction names, read with the variables in effect where it runs and
/// its group left off, or None for one that does not read.
fn user_named(dockerfile: &Dockerfile, user: &UserInEffect<'_>) -> Option<String> {
    let Arguments::User(arguments) = &user.instruction.arguments else { return None };
    let read = user.variables.expand(&arguments.user, dockerfile.escape);
    let named = read.text.split(':').next().unwrap_or_default().trim();
    read.unresolved.is_empty().then(|| named.to_string())
}

/// Finds a final stage that runs its command as root.
pub fn finding(signature: &Signature, path: &FilePath, dockerfile: &Dockerfile) -> Option<MatchedFinding> {
    let stage = dockerfile.final_stage()?;
    if !sets_a_command(dockerfile, stage) {
        return None;
    }
    let (evidence, line) = match dockerfile.user_in_effect(stage) {
        Some(user) => {
            let named = user_named(dockerfile, &user)?;
            if !(named.eq_ignore_ascii_case("root") || named == "0") {
                return None;
            }
            (format!("the final image runs as root: USER {}", clipped(&named)), user.instruction.line)
        }
        None => {
            let from = dockerfile.stage_instructions(stage).first()?;
            let mut base = stage;
            while let Some(earlier) = base.base_stage.and_then(|index| dockerfile.stages.get(index)) {
                base = earlier;
            }
            if base_names_a_user(signature, &base.image_read.text) {
                return None;
            }
            let image = clipped(&base.image_read.text);
            (format!("the final image sets no USER, so it runs as its base image's user ({image}), which is root unless that image names another"), from.line)
        }
    };
    Some(weakness_finding(signature, path, evidence, u64::try_from(line).ok()))
}
