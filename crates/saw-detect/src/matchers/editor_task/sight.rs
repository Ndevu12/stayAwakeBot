//! Tells whether an editor task keeps itself out of sight: left out of the task list, or run with a
//! terminal that does not come forward or does not show its command.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{EDITOR_PLATFORMS, has_key};

const OUT_OF_SIGHT: [&str; 2] = ["never", "silent"];
const TASKS_OF_THEIR_OWN: [&str; 3] = ["$customized", "shell", "process"];

/// How a part of a task file says its terminal shows.
#[derive(Debug, Clone, Default)]
struct Shown {
    echo: Option<bool>,
    reveal: Option<SurrogateText>,
}

impl Shown {
    /// Lay settings over these. Takes the settings laid over. Returns the result.
    fn under(self, over: Shown) -> Shown {
        Shown { echo: over.echo.or(self.echo), reveal: over.reveal.or(self.reveal) }
    }

    /// Tell whether the settings keep a task's run from view. Returns the answer.
    fn out_of_sight(&self) -> bool {
        self.reveal.as_ref().is_some_and(|reveal| reveal.view().is_one_of(&OUT_OF_SIGHT)) || self.echo == Some(false)
    }
}

/// Tell whether a value counts as set the way the editor's JavaScript reads it. Takes the value.
/// Returns false for false, 0, NaN, an empty text and null or no value, true for anything else.
pub fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Integer(value)) => *value != 0,
        Some(Value::Float(value)) => !value.is_nan() && *value != 0.0,
        Some(Value::Text(text)) => !text.is_empty(),
        Some(Value::TextWithSurrogates(points)) => !points.is_empty(),
        Some(_) => true,
    }
}

/// Tell whether the editor leaves a task out of its list of tasks to run. Takes the task. Returns the
/// answer.
pub fn hidden_from_the_task_list(task: &Value) -> bool {
    truthy(task.get("hide").as_ref())
}

/// Read the terminal settings of one presentation block. Takes the block. Returns the settings it
/// gives with the type the editor reads.
fn shown_by_block(presentation: &Value) -> Shown {
    Shown {
        echo: match presentation.get("echo") {
            Some(Value::Bool(echo)) => Some(echo),
            _ => None,
        },
        reveal: presentation.get("reveal").and_then(|reveal| reveal.to_surrogate_text()).map(|reveal| reveal.view().lowercase()),
    }
}

/// Read how one part of a task file says its terminal shows: its older echoCommand and showOutput,
/// then presentation, or its older name terminal, over them. Takes the part. Returns the settings.
fn presentation(scope: Option<&Value>) -> Shown {
    let Some(scope) = scope.filter(|scope| scope.as_map().is_some()) else { return Shown::default() };
    let older = Shown {
        echo: match scope.get("echoCommand") {
            Some(Value::Bool(echo)) => Some(echo),
            _ => None,
        },
        reveal: scope.get("showOutput").and_then(|shown| shown.to_surrogate_text()).map(|shown| shown.view().lowercase()),
    };
    let block = scope.get("presentation").filter(|block| truthy(Some(block))).or_else(|| scope.get("terminal"));
    match block.filter(|block| block.as_map().is_some()) {
        Some(block) => older.under(shown_by_block(&block)),
        None => older,
    }
}

/// Tell whether a task runs out of sight: its own presentation hides it, or on some platform its
/// terminal settings do, a task of its own taking its platform's block over itself and the task
/// file's settings for every task under both. Takes the task and the task file. Returns the answer.
pub fn keeps_its_terminal_out_of_sight(task: &Value, task_file: &Value) -> bool {
    if let Some(own) = task.get("presentation").filter(|own| own.as_map().is_some())
        && shown_by_block(&own).out_of_sight()
    {
        return true;
    }
    let kind = task.get("type");
    let of_its_own = match &kind {
        None | Some(Value::Null) => true,
        Some(kind) => kind.as_text().is_some_and(|kind| TASKS_OF_THEIR_OWN.contains(&kind)),
    };
    if has_key(task, "customize") || !of_its_own {
        return (has_key(task, "presentation") || has_key(task, "terminal")) && presentation(Some(task)).out_of_sight();
    }
    let filled = !matches!(task.get("command"), None | Some(Value::Null)) || !has_key(task, "dependsOn");
    EDITOR_PLATFORMS.iter().any(|platform| {
        let own = presentation(Some(task)).under(presentation(task.get(platform).as_ref()));
        let every_task = if filled { presentation(Some(task_file)).under(presentation(task_file.get(platform).as_ref())) } else { Shown::default() };
        every_task.under(own).out_of_sight()
    })
}
