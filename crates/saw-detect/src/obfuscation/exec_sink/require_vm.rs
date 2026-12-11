//! Finds `require('vm').runInContext(` with any run of block comments before the module name: the
//! sink form whose pattern, written as main writes it, takes time exponential in the comments when
//! the call does not finish. The comment run is walked as `comment_runs` walks it.

use std::sync::LazyLock;

use saw_utils::patterns::Pattern;

use crate::taint::comment_runs::CommentRun;
use crate::taint::text_places::Compiled;

/// `require(` and the spaces after it, before any comments.
static REQUIRE_CALL: Compiled = LazyLock::new(|| Pattern::ignoring_case(r"\brequire\s*\(\s*"));
/// The module name `vm` in quotes and the `.runInContext(` called on what it loads.
static VM_RUN: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"[\"']vm[\"']\s*\)\s*(?:\?\s*)?\.\s*runInContext\s*\("#));

/// `require('vm').runInContext(`, the arm of main's `_EXEC_SINK` with the comment loop.
pub(super) static REQUIRE_VM_RUN: CommentRun = CommentRun { head: &REQUIRE_CALL, tail: &VM_RUN };
