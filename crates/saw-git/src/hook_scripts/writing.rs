//! Writing the hook script saw installs for an event, and every script an earlier saw installed.

use saw_utils::shell_words::quote;

use super::MARKER;
use super::pieces::{
    FEED_PAIRS, LFS_MISSING, LFS_MISSING_WITHOUT_INSTALL_ADVICE, RUN_OWN_HOOK_AS_EARLIER,
    RUN_OWN_HOOK_WITH_THE_GIVEN_PATH, SET_PATH_TO_ITS_ABSOLUTE_FOLDERS, chain, read_input,
};

/// The three lines that name a script's event and the saw it calls.
pub(super) struct Parts {
    head: String,
    local: String,
    run_saw: String,
}

/// Write the header, the line naming the person's own hook, and the saw command of the script for
/// an event. Takes the event, the `saw` executable and the operator config, if any. Returns them.
pub(super) fn parts(event: &str, saw: &str, config: Option<&str>) -> Parts {
    let config_words = config
        .filter(|config| !config.is_empty())
        .map(|config| format!(" --config {}", quote(config).with_surrogates_replaced()))
        .unwrap_or_default();
    Parts {
        head: format!(
            "#!/bin/sh\n# {MARKER} ({event}) — installed by `saw hook install` (#1195). Must never fail git.\n"
        ),
        local: format!("_local=\"$(dirname \"$0\")/{event}.local\"\n"),
        run_saw: format!("{} hook run{config_words} {event}", quote(saw).with_surrogates_replaced()),
    }
}

/// The shape of a script: run after git brings commits in, after a rewrite, or before a push.
#[derive(Clone, Copy)]
enum Shape {
    Inbound,
    Rewrite,
    Push,
}

/// One way saw has written a script: its shape and the lines that differ between saws.
#[derive(Clone, Copy)]
pub(super) struct Writer {
    shape: Shape,
    set_path: &'static str,
    run_own_hook: &'static str,
    guards_input: bool,
    lfs_missing: &'static str,
}

const fn current(shape: Shape) -> Writer {
    Writer {
        shape,
        set_path: SET_PATH_TO_ITS_ABSOLUTE_FOLDERS,
        run_own_hook: RUN_OWN_HOOK_WITH_THE_GIVEN_PATH,
        guards_input: true,
        lfs_missing: LFS_MISSING,
    }
}

const fn as_earlier(shape: Shape) -> Writer {
    Writer { set_path: "", run_own_hook: RUN_OWN_HOOK_AS_EARLIER, ..current(shape) }
}

const fn unguarded(writer: Writer) -> Writer {
    Writer { guards_input: false, ..writer }
}

const INBOUND: [Writer; 2] = [current(Shape::Inbound), as_earlier(Shape::Inbound)];
const REWRITE: [Writer; 4] = [
    current(Shape::Rewrite),
    as_earlier(Shape::Rewrite),
    unguarded(as_earlier(Shape::Rewrite)),
    as_earlier(Shape::Inbound),
];
const PUSH: [Writer; 4] = [
    current(Shape::Push),
    as_earlier(Shape::Push),
    unguarded(as_earlier(Shape::Push)),
    Writer { lfs_missing: LFS_MISSING_WITHOUT_INSTALL_ADVICE, ..unguarded(as_earlier(Shape::Push)) },
];

/// Name every way saw has written the script for an event, newest first. Takes the event. Returns
/// them, none for an event saw installs no script for.
pub(super) fn writers(event: &str) -> &'static [Writer] {
    match event {
        "post-checkout" | "post-merge" => &INBOUND,
        "post-rewrite" => &REWRITE,
        "pre-push" => &PUSH,
        _ => &[],
    }
}

impl Writer {
    /// Write the script. Takes its parts. Returns the script.
    pub(super) fn write(&self, parts: &Parts) -> String {
        let Parts { head, local, run_saw } = parts;
        let (set_path, run_own_hook) = (self.set_path, self.run_own_hook);
        match self.shape {
            Shape::Inbound => format!(
                "{head}{set_path}{run_saw} \"$@\" </dev/null || true\n{local}[ -x \"$_local\" ] && {run_own_hook} || true\nexit 0\n"
            ),
            Shape::Rewrite => format!(
                "{head}{set_path}{local}{FEED_PAIRS}{}_feed | {run_saw} \"$@\" || true\nif [ -x \"$_local\" ]; then _feed | {run_own_hook}; fi\nexit 0\n",
                read_input("_pairs", self.guards_input)
            ),
            Shape::Push => format!(
                "{head}{set_path}{local}{}{}_feed | {run_saw} \"$@\" || true\n_feed | _chain \"$@\"\nexit $?\n",
                chain(self.lfs_missing, run_own_hook),
                read_input("_refs", self.guards_input)
            ),
        }
    }
}

/// Write the hook script saw installs for an event. Takes the event, the `saw` executable it calls
/// and the operator config, if any. Returns the script, None for an event saw installs none for.
pub fn render(event: &str, saw: &str, config: Option<&str>) -> Option<String> {
    writers(event).first().map(|writer| writer.write(&parts(event, saw, config)))
}

/// Write every hook script an earlier saw installed for an event, newest first. Takes the event, the
/// `saw` executable they call and the operator config, if any. Returns the scripts.
pub fn render_earlier(event: &str, saw: &str, config: Option<&str>) -> Vec<String> {
    let parts = parts(event, saw, config);
    writers(event).iter().skip(1).map(|writer| writer.write(&parts)).collect()
}
