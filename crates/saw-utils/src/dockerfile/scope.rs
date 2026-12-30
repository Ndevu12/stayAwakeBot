//! The variables in effect at each instruction: `ARG` defaults and `ENV` values, the stage's own
//! and those an earlier stage it builds on set with `ENV`.

use super::Dockerfile;
use super::arguments::Arguments;
use super::expansion::{Expanded, expand_word};
use super::instruction::Instruction;

/// Names the instruction that set a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableSource {
    Arg,
    Env,
}

/// Holds one variable: its name, its value, none for an `ARG` declared without one, and its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    pub value: Option<String>,
    pub source: VariableSource,
}

/// Holds the variables in effect at one point of a Dockerfile, one entry per name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Variables {
    entries: Vec<Variable>,
}

impl Variables {
    /// Gives every variable, in the order first set.
    pub fn entries(&self) -> &[Variable] {
        &self.entries
    }

    /// Gives the variable with this name.
    pub fn get(&self, name: &str) -> Option<&Variable> {
        self.entries.iter().find(|variable| variable.name == name)
    }

    /// Gives the value of the variable with this name.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|variable| variable.value.as_deref())
    }

    /// Reads a word with these variables, the way the builder reads `ENV`, `USER` or `FROM`.
    pub fn expand(&self, text: &str, escape: char) -> Expanded {
        expand_word(text, escape, &|name| self.value(name).map(String::from))
    }

    /// Sets a variable, an `ARG` leaving in place a value `ENV` set.
    fn set(&mut self, name: &str, value: Option<String>, source: VariableSource) {
        let variable = Variable { name: name.to_string(), value, source };
        match self.entries.iter_mut().find(|entry| entry.name == name) {
            Some(entry) if entry.source == VariableSource::Env && source == VariableSource::Arg => {}
            Some(entry) => *entry = variable,
            None => self.entries.push(variable),
        }
    }

    /// Applies an `ARG` or `ENV` instruction, each value read with the variables before it.
    fn apply(&mut self, instruction: &Instruction, escape: char, globals: Option<&Variables>) {
        let before = self.clone();
        match &instruction.arguments {
            Arguments::Declarations(declarations) if instruction.is("ARG") => {
                for declaration in declarations {
                    let value = match &declaration.raw_default {
                        Some(default) => Some(before.expand(default, escape).text),
                        None => globals.and_then(|globals| globals.value(&declaration.name)).map(String::from),
                    };
                    self.set(&declaration.name, value, VariableSource::Arg);
                }
            }
            Arguments::Pairs(pairs) if instruction.is("ENV") => {
                for pair in pairs {
                    self.set(&pair.key, Some(before.expand(&pair.raw_value, escape).text), VariableSource::Env);
                }
            }
            _ => {}
        }
    }

    /// Keeps only the variables `ENV` set, the ones a later stage inherits.
    fn inherited(mut self) -> Variables {
        self.entries.retain(|variable| variable.source == VariableSource::Env);
        self
    }
}

/// Gives the variables the `ARG` instructions before the first `FROM` declare.
pub(crate) fn global_variables(instructions: &[Instruction], escape: char) -> Variables {
    let mut globals = Variables::default();
    for instruction in instructions.iter().take_while(|instruction| !instruction.is("FROM")) {
        globals.apply(instruction, escape, None);
    }
    globals
}

impl Dockerfile {
    /// Gives the variables the `ARG` instructions before the first `FROM` declare.
    pub fn global_variables(&self) -> Variables {
        global_variables(&self.instructions, self.escape)
    }

    /// Gives the variables in effect when the instruction at this place runs.
    pub fn variables_before(&self, instruction: usize) -> Variables {
        let found = self.instructions.get(instruction);
        match found.and_then(|found| found.stage).filter(|_| !found.is_some_and(|found| found.is("FROM"))) {
            Some(stage) => self.stage_variables(stage, instruction),
            None => {
                let first_from = self.instructions.iter().position(|found| found.is("FROM")).unwrap_or(self.instructions.len());
                global_variables(&self.instructions[..instruction.min(first_from)], self.escape)
            }
        }
    }

    /// Reads a word the way the instruction at this place would read it.
    pub fn expand_at(&self, instruction: usize, text: &str) -> Expanded {
        self.variables_before(instruction).expand(text, self.escape)
    }

    /// Gives the variables in effect in a stage just before the instruction at `until`.
    fn stage_variables(&self, stage: usize, until: usize) -> Variables {
        let Some(found) = self.stages.get(stage) else { return Variables::default() };
        let mut scope = match found.base_stage {
            Some(base) => self.stage_variables(base, self.stages[base].instructions.end).inherited(),
            None => Variables::default(),
        };
        let globals = self.global_variables();
        let first = found.instructions.start + 1;
        for instruction in &self.instructions[first..until.clamp(first, found.instructions.end)] {
            scope.apply(instruction, self.escape, Some(&globals));
        }
        scope
    }
}
