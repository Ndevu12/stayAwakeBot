//! Reads a Dockerfile or Containerfile by Docker's grammar into its directives, comments,
//! instructions, heredocs, stages and variables, with a note for each part that does not read.

mod arguments;
mod directives;
mod expansion;
mod flags;
mod forms;
mod heredoc;
mod image_reference;
mod instruction;
mod instruction_reading;
mod lines;
mod marker_words;
mod mounts;
mod names;
mod notes;
mod reading;
mod scope;
mod stages;
mod variables;
mod words;

pub use arguments::{Arguments, FromArguments, RunArguments, Transfer, UserArguments};
pub use directives::ParserDirective;
pub use expansion::{Expanded, MOST_SUBSTITUTED_CHARACTERS, expand_word, variable_references};
pub use flags::Flag;
pub use forms::Form;
pub use heredoc::Heredoc;
pub use image_reference::ImageReference;
pub use instruction::Instruction;
pub use lines::Comment;
pub use mounts::{Mount, MountOption};
pub use names::is_dockerfile_name;
pub use notes::{ReadNote, ReadProblem};
pub use reading::read_dockerfile;
pub use variables::{MOST_HELD_CHARACTERS, MOST_LISTED_NAMES, MOST_NAME_CHARACTERS, Variable, VariableSource, Variables};
pub use stages::Stage;
pub use words::{ArgDeclaration, KeyValue};

/// Holds a Dockerfile as read: its escape character, directives, comments, instructions in
/// order, build stages, and a note for each part that did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dockerfile {
    pub escape: char,
    pub directives: Vec<ParserDirective>,
    pub comments: Vec<Comment>,
    pub instructions: Vec<Instruction>,
    pub stages: Vec<Stage>,
    pub notes: Vec<ReadNote>,
}

impl Dockerfile {
    /// Gives the last stage, the one a build without a target produces.
    pub fn final_stage(&self) -> Option<&Stage> {
        self.stages.last()
    }

    /// Gives the last stage with this name, in any case.
    pub fn stage_named(&self, name: &str) -> Option<&Stage> {
        self.stages.iter().rev().find(|stage| stage.name.as_deref().is_some_and(|own| own.eq_ignore_ascii_case(name)))
    }

    /// Gives a stage's instructions, its `FROM` first.
    pub fn stage_instructions(&self, stage: &Stage) -> &[Instruction] {
        &self.instructions[stage.instructions.clone()]
    }

    /// Gives the value of a directive, by its lower-case name.
    pub fn directive(&self, name: &str) -> Option<&str> {
        self.directives.iter().find(|directive| directive.name == name).map(|directive| directive.value.as_str())
    }

    /// Gives the instructions a stage's base stage defers to it with `ONBUILD`, in the order written:
    /// BuildKit runs them at the start of that stage only, before its own.
    pub fn inherited_triggers<'d>(&'d self, stage: &Stage) -> impl Iterator<Item = &'d Instruction> + 'd {
        let base = stage.base_stage.and_then(|base| self.stages.get(base));
        base.map(|base| self.stage_instructions(base)).unwrap_or_default().iter().filter_map(|instruction| match &instruction.arguments {
            Arguments::OnBuild(deferred) => Some(&**deferred),
            _ => None,
        })
    }

    /// Gives the `USER` in effect at the end of a stage, in build order: the stage's own last one,
    /// else the last its base stage defers to it, else the one in effect at the end of that base.
    pub fn user_in_effect(&self, stage: &Stage) -> Option<UserInEffect<'_>> {
        let mut next = self.stages.get(stage.index);
        while let Some(found) = next {
            let own = self.stage_instructions(found).iter().enumerate().rev().find(|(_, instruction)| instruction.is("USER"));
            if let Some((offset, instruction)) = own {
                return Some(UserInEffect { instruction, variables: self.variables_before(found.instructions.start + offset) });
            }
            let deferred = self.inherited_triggers(found).enumerate().filter(|(_, trigger)| trigger.is("USER")).last();
            if let Some((count, instruction)) = deferred {
                return Some(UserInEffect { instruction, variables: self.variables_before_trigger(found.index, count) });
            }
            next = found.base_stage.and_then(|base| self.stages.get(base));
        }
        None
    }
}

/// Holds the `USER` instruction in effect at the end of a stage, and the variables in effect
/// where it runs.
#[derive(Debug, Clone)]
pub struct UserInEffect<'d> {
    pub instruction: &'d Instruction,
    pub variables: Variables,
}
