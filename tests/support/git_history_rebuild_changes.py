"""The history cases the rebuild reads differently from main by design, with why."""

# A conflict resolution is judged by the lines it wrote itself, where main reads a conflicted path by its content alone.
RESOLUTION_WROTE = {
    "markers a side wrote in one line": "the resolution joins the side's two marker lines into one line no version holds",
    "conflicted markers past an empty earlier budget": "the resolution wrote the markers, so the merge is flagged for that, not left unchecked",
    "markers the merge wrote (conflict=True)": "the merge's payload finding also names the conflicted path the resolution wrote lines at",
}

# A commit that is not a merge answers for a known payload it wrote, confirmed and at its signature's own severity, at every name.
COMMIT_WROTE_PAYLOAD = {
    "a line a side wrote, in other letters and another file",
    "a merge of three branches",
    "an install script a side wrote, in other spacing",
    "an install script the merge kept",
    "both sides kept",
    "markers a side wrote in one line",
    "markers a side wrote under a name that is not UTF-8, with a merge base",
    "markers an unrelated parent wrote under a name that is not UTF-8 (FE)",
    "markers an unrelated parent wrote under a name that is not UTF-8 (FF)",
}
