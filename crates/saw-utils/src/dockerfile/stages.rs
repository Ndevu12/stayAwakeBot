//! The build stages of a Dockerfile: each `FROM`, the instructions after it, and the earlier
//! stage it builds on.

use std::ops::Range;

use super::arguments::Arguments;
use super::expansion::Expanded;
use super::image_reference::ImageReference;
use super::instruction::Instruction;
use super::notes::{ReadNote, ReadProblem};
use super::scope::global_variables;

/// Holds one build stage: its place, name, platform, image as written, as read with the
/// variables declared before the first `FROM`, the earlier stage it names, and its instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    pub index: usize,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub image_as_written: String,
    pub image_read: Expanded,
    pub image: ImageReference,
    pub base_stage: Option<usize>,
    pub instructions: Range<usize>,
}

/// Marks each instruction with its stage and builds the stages, noting instructions before any.
pub(crate) fn assign_stages(instructions: &mut [Instruction], escape: char, notes: &mut Vec<ReadNote>) -> Vec<Stage> {
    let globals = global_variables(instructions, escape);
    let mut stages: Vec<Stage> = Vec::new();
    for (place, instruction) in instructions.iter_mut().enumerate() {
        if let Arguments::From(from) = &instruction.arguments {
            if let Some(previous) = stages.last_mut() {
                previous.instructions.end = place;
            }
            let image_read = globals.expand(&from.image, escape);
            let named = image_read.text.to_ascii_lowercase();
            let base_stage = stages.iter().position(|stage| stage.name.as_deref() == Some(named.as_str()));
            stages.push(Stage {
                index: stages.len(),
                name: from.stage_name.clone(),
                platform: instruction.flag_value("platform").map(String::from),
                image_as_written: from.image.clone(),
                image: ImageReference::parse(&image_read.text),
                image_read,
                base_stage,
                instructions: place..place + 1,
            });
        } else if stages.is_empty() && !instruction.is("ARG") {
            notes.push(ReadNote::at(instruction.line, ReadProblem::OutsideAnyStage(instruction.keyword.clone())));
        }
        instruction.stage = stages.last().map(|stage| stage.index);
    }
    if let Some(last) = stages.last_mut() {
        last.instructions.end = instructions.len();
    }
    stages
}
