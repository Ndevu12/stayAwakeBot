//! The variables in effect at each instruction: those declared before the first `FROM`, and in a
//! stage its own `ARG` and `ENV` values after those of the earlier stages it builds on.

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

impl Dockerfile {
    /// Gives the variables the `ARG` instructions before the first `FROM` declare.
    pub fn global_variables(&self) -> Variables {
        global_variables_noting(&self.instructions, self.escape).0
    }

    /// Gives the variables in effect when the instruction at this place runs.
    pub fn variables_before(&self, instruction: usize) -> Variables {
        let found = self.instructions.get(instruction);
        match found.and_then(|found| found.stage).filter(|_| !found.is_some_and(|found| found.is("FROM"))) {
            Some(stage) => self.stage_variables(stage, instruction),
            None => {
                let first_from = self.instructions.iter().position(|found| found.is("FROM")).unwrap_or(self.instructions.len());
                global_variables_noting(&self.instructions[..instruction.min(first_from)], self.escape).0
            }
        }
    }

    /// Reads a word the way the instruction at this place would read it.
    pub fn expand_at(&self, instruction: usize, text: &str) -> Expanded {
        self.variables_before(instruction).expand(text, self.escape)
    }

    /// Gives the variables in effect in a stage just before the instruction at `until`, replaying
    /// the stages it builds on from the oldest.
    fn stage_variables(&self, stage: usize, until: usize) -> Variables {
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
            let first = found.instructions.start + 1;
            let end = if *index == stage { until.clamp(first, found.instructions.end) } else { found.instructions.end };
            for instruction in &self.instructions[first..end] {
                scope.apply(instruction, self.escape, Some(&globals));
            }
            if *index != stage {
                scope = scope.inherited();
            }
        }
        scope
    }
}
