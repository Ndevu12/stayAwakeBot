"""Sets aside the engine's findings in a tracked folder that main leaves out by its name."""


def without_tracked_left_out(main: dict, engine: dict, folder: str) -> tuple[dict, int]:
    """Drop the engine's findings under a folder where main has none there, with their counts.
    Returns the result and how many findings were dropped."""
    def in_folder(finding: dict) -> bool:
        return str(finding.get("path", "")).startswith(folder)

    if any(in_folder(finding) for finding in main["findings"]):
        return engine, 0
    under = [finding for finding in engine["findings"] if in_folder(finding)]
    kept = {**engine, "findings": [finding for finding in engine["findings"] if finding not in under]}
    if "summary" in engine:
        kept["summary"] = uncounted(engine["summary"], under)
    return kept, len(under)


def uncounted(summary: dict | None, findings: list[dict]) -> dict | None:
    """Take some findings out of a result's summary counts."""
    if summary is None:
        return None
    counted = {**summary, "total": summary["total"] - len(findings)}
    for key, field in (("by_severity", "severity"), ("by_category", "category"), ("by_confidence", "confidence")):
        counts = dict(summary.get(key, {}))
        for finding in findings:
            name = finding.get(field)
            counts[name] = counts.get(name, 0) - 1
            if counts[name] == 0:
                del counts[name]
        counted[key] = counts
    return counted
