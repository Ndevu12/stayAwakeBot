//! The variables in effect at each instruction: those declared before the first `FROM`, and in a
//! stage its own `ARG` and `ENV` values after those of the earlier stages it builds on and the
//! `ONBUILD ARG` and `ONBUILD ENV` its base stage defers to it.

use super::Dockerfile;
use super::expansion::Expanded;
use super::instruction::Instruction;
use super::variables::Variables;

/// Gives the variables the `ARG` instructions before the first `FROM` declare, with the line and
/// name of each value cut short.
pub(crate) fn global_variables_noting(instructions: &[Instruction], escape: char) -> (Variables, Vec<(usize, String)>) {
    let mut globals = Variables::default();
    let mut cut_short = Vec::new();
    for instruction in instructions.iter().take_while(|instruction| !instruction.is("FROM")).filter(|instruction| instruction.is("ARG")) {
        cut_short.extend(globals.apply(instruction, escape, None).into_iter().map(|name| (instruction.line, name)));
    }
    (globals, cut_short)
}

/// Where in a stage its variables are read: before the trigger its base stage defers at this
/// count, or before the instruction at this place, every trigger run.
#[derive(Clone, Copy)]
enum StagePoint {
    Trigger(usize),
    Instruction(usize),
}

impl Dockerfile {
    /// Gives the variables the `ARG` instructions before the first `FROM` declare.
    pub fn global_variables(&self) -> Variables {
        global_variables_noting(&self.instructions, self.escape).0
    }

    /// Gives the variables in effect when the instruction at this place runs.
    pub fn variables_before(&self, instruction: usize) -> Variables {
        let found = self.instructions.get(instruction);
        match found.and_then(|found| found.stage).filter(|_| !found.is_some_and(|found| found.is("FROM"))) {
            Some(stage) => self.stage_variables(stage, StagePoint::Instruction(instruction)),
            None => {
                let first_from = self.instructions.iter().position(|found| found.is("FROM")).unwrap_or(self.instructions.len());
                global_variables_noting(&self.instructions[..instruction.min(first_from)], self.escape).0
            }
        }
    }

    /// Gives the variables in effect when the trigger at this count, of those a stage's base stage
    /// defers to it, runs.
    pub fn variables_before_trigger(&self, stage: usize, trigger: usize) -> Variables {
        self.stage_variables(stage, StagePoint::Trigger(trigger))
    }

    /// Reads a word the way the instruction at this place would read it.
    pub fn expand_at(&self, instruction: usize, text: &str) -> Expanded {
        self.variables_before(instruction).expand(text, self.escape)
    }

    /// Gives the variables in effect at a point of a stage, replaying the stages it builds on from
    /// the oldest, each after the triggers its base stage defers to it.
    fn stage_variables(&self, stage: usize, point: StagePoint) -> Variables {
        let mut chain = Vec::new();
        let mut next = self.stages.get(stage).map(|found| found.index);
        while let Some(index) = next {
            chain.push(index);
            next = self.stages[index].base_stage;
        }
        let globals = self.global_variables();
        let mut scope = Variables::default();
        for index in chain.iter().rev() {
            let found = &self.stages[*index];
            let (triggers_run, until) = match point {
                _ if *index != stage => (usize::MAX, found.instructions.end),
                StagePoint::Trigger(count) => (count, found.instructions.start + 1),
                StagePoint::Instruction(until) => (usize::MAX, until),
            };
            for trigger in self.inherited_triggers(found).take(triggers_run) {
                scope.apply(trigger, self.escape, Some(&globals));
            }
            let first = found.instructions.start + 1;
            for instruction in &self.instructions[first..until.clamp(first, found.instructions.end)] {
                scope.apply(instruction, self.escape, Some(&globals));
            }
            if *index != stage {
                scope = scope.inherited();
            }
        }
        scope
    }
}
