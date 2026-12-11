#!/usr/bin/env python3
"""Renderers for a scan payload.

Two surfaces, two shapes:
  * `render_terminal` — the interactive surface. An ALIGNED, column-padded table that
    lists only the targets that need attention (infected / suspicious / error) and
    summarises the clean ones as a count, so a 70-repo sweep isn't a wall of "clean".
  * `render_markdown` — the persisted `-d` bundle. Full markdown, every target listed
    (a complete inventory for the durable record).

Evidence shape differs by surface: a raw string on the terminal, a redact() fingerprint
dict when persisted — `_fmt_evidence` handles both.
"""
from __future__ import annotations

from typing import Any

from stayawake.bots.security.dependencies.remediation import (
    WHAT_THEY_CHANGE_MARKDOWN, dependency_actions, markdown_lines)
from stayawake.bots.security.found import described, is_a_commit, what_it_is
from stayawake.bots.security.host_note import scan_host_note
from stayawake.bots.security.redaction import redact, render_redacted
from stayawake.bots.security.signatures import runs_on_this_machine
from stayawake.utils.render import MARKER, SEVERITY, STATUS, paint, rule
from stayawake.utils import textsafe

# A note is tool-authored text that may QUOTE committer-chosen paths, so it is longer
# than a single field but still never printed raw.
_NOTE_LIMIT = 2000

_ACTION_LIMIT = 50

_SEV_COLOR = {s: SEVERITY[s] for s in ("critical", "high", "medium")}


def _fmt_evidence(ev: Any, encode, *, composed: bool = False) -> str:
    """Evidence rendered for ONE surface — `encode` supplies that surface's escaping.

    A `redact()` fingerprint is already inert (a dict of hash, length and a `repr`-ed preview) and
    renders as-is. A raw snippet is attacker-chosen file bytes and must be encoded: it reached the
    terminal verbatim, so an escape sequence in a scanned file could retitle the window, clear the
    screen, or emit text a CI system reads as its own instructions."""
    if isinstance(ev, dict):                      # already a fingerprint (the persisted bundle)
        return encode(render_redacted(ev))        # repr() escapes control chars, not markdown
    if not composed:
        # A window of the scanned file. Shown as a fingerprint with a bounded preview rather than a
        # clean pasteable payload: handing one over invites hand-editing malware, which misses the
        # second stage and destroys the artifact. The preview is long enough to recognise a false
        # positive (see redaction.PREVIEW_LEN); `--json` still carries the whole snippet for tooling.
        return encode(render_redacted(redact(ev)))
    return encode(ev)


# How long saw's own evidence may run on a terminal line, and the least of its opening kept when it
# is shortened: enough to say what was found.
_EVIDENCE_LIMIT = 300
_OPENING_KEPT = 100


def _middle_shortened(text: str, limit: int = _EVIDENCE_LIMIT) -> str:
    """Shorten saw's own evidence by cutting its middle. Takes the text and the limit. Returns the
    text whole when it fits; else its opening, "…", and as many of its closing clauses as fit, so
    what it ends with (whether the change is still in the working tree, and who made it) stays on
    the line."""
    if len(text) <= limit:
        return text
    closing: list[str] = []
    for clause in reversed(text.split("; ")[1:]):
        if len("; ".join([clause, *closing])) > limit - _OPENING_KEPT - len("…; "):
            break
        closing.insert(0, clause)
    ending = "…; " + "; ".join(closing) if closing else "…"
    return text[:limit - len(ending)].rstrip("; ") + ending


def _shown_evidence(ev: Any, encode, *, composed: bool = False) -> str:
    """Show evidence on the terminal. Takes the evidence, the terminal's escaping and whether saw
    wrote it. Returns what saw wrote, shortened in its middle when long, or a bounded, quoted
    preview of the file's bytes."""
    if composed and not isinstance(ev, dict):
        # Escaping may lengthen the text a little; the doubled bound keeps its ending on the line.
        return encode(_middle_shortened(str(ev)), 2 * _EVIDENCE_LIMIT)
    window = ev if isinstance(ev, dict) else redact(ev)
    cut = "…" if window["len"] > len(window["preview"]) else ""
    return encode(window["preview"] + cut)


def _loc(item: dict, encode) -> str:
    """`path:line`, with the PATH encoded — whoever writes the repository names the file."""
    if is_a_commit(item.get("path"), item.get("commit_sha")):
        return encode(f"commit {item['path']}", _LOC_LIMIT)
    line = f":{item['line']}" if item.get("line") else ""
    # Truncate the PATH, never the line number: encoding the joined string put `:42` inside the
    # 300-char limit, so a 300+ char path (routine in nested node_modules) silently lost its line.
    encoded_line = encode(line, _LOC_LIMIT).strip("`") if line else ""
    room = _LOC_LIMIT - len(encoded_line) - 1
    path = encode(item["path"], _LOC_LIMIT).strip("`")
    if len(path) > room:
        path = "…" + path[-room:]
    return encode(f"{path}{line}", _LOC_LIMIT + len(path) + len(encoded_line))


def _verdict(r: dict[str, Any]) -> tuple[int, str] | None:
    """(sort-priority, label) for a non-clean result, or None for a clean one."""
    if r["infected"]:
        return 0, "INFECTED"
    if r.get("suspicious"):
        return 1, "SUSPECT"
    if r["error"]:
        return 2, "ERROR"
    if r.get("residue"):
        return 3, "RESIDUE"
    return None


def _label(r: dict[str, Any]) -> str:
    v = _verdict(r)
    return v[1] if v else "clean"


def _label_color(label: str) -> str | None:
    return STATUS.get(label)     # INFECTED/SUSPECT/ERROR/clean → their code; anything else → None


def render_terminal(payload: dict[str, Any], *, color: bool = False,
                    collapse_clean_over: int = 0, detail: bool = True) -> str:
    s = payload["summary"]
    header = (f"{s['targets']} targets · {s['infected']} infected · "
              f"{s.get('suspicious', 0)} suspicious · {s.get('residue', 0)} residue · "
              f"{s['findings']} findings ({s['critical']} critical, {s['high']} high)")
    if s.get("advisories"):
        header += f" {MARKER['meta']} {s['advisories']} advisories"
    out = [f"Security scan — {payload['generated_at']}", "", header, ""]

    results = payload["results"]
    if not results:
        out += ["No targets scanned.", "", _host_note(payload, textsafe.plain)]
        return "\n".join(out) + "\n"

    ordered = sorted(results, key=report_order)
    collapse = bool(collapse_clean_over) and len(results) > collapse_clean_over
    rows = [r for r in ordered if _verdict(r) is not None] if collapse else ordered
    clean_n = len(results) - len(rows)

    if rows:
        headers = ("STATUS", "FINDINGS", "SEVERITY", "TARGET")
        body = [(_label(r), str(r["summary"]["total"]),
                 r["summary"]["max_severity"] or "—", textsafe.plain(r["target"])) for r in rows]
        widths = [max(len(headers[i]), *(len(row[i]) for row in body)) for i in range(4)]
        out.append("  ".join(headers[i].ljust(widths[i]) for i in range(4)))
        out.append("  ".join(rule(w) for w in widths))
        for label, total, sev, target in body:
            cells = [label.ljust(widths[0]), total.ljust(widths[1]),
                     sev.ljust(widths[2]), target]
            cells[0] = paint(cells[0], _label_color(label), on=color)
            out.append("  ".join(cells))
    if clean_n:
        out.append(paint(f"… and {clean_n} clean repositor{'y' if clean_n == 1 else 'ies'} "
                         "— full inventory in the --json / -d report", STATUS["clean"], on=color))

    flagged = [r for r in ordered
               if (r["infected"] or r.get("suspicious") or r.get("residue")) and r["findings"]]
    if flagged and not detail:
        n = len(flagged)
        out += ["", f"What was found in the {n} flagged "
                    f"repositor{'y' if n == 1 else 'ies'} is in the full report named below."]
    elif flagged:
        out += ["", "Findings"]
        for r in flagged:
            label = _label(r)
            total = r["summary"]["total"]
            safe_target = textsafe.plain(r["target"])   # repo-derived: never printed raw
            head_plain = f"{safe_target} — {label} {MARKER['meta']} {total} finding(s)"
            out += ["",
                    f"  {paint(safe_target, _label_color(label), on=color)} — {label} "
                    f"{MARKER['meta']} {total} finding(s)",
                    "  " + rule(len(head_plain))]
            tags = [f"[{f['severity']} {MARKER['meta']} {f.get('confidence', 'confirmed')}]"
                    for f in r["findings"]]
            tw = max(len(t) for t in tags)
            for f, tag in zip(r["findings"], tags):
                loc = _loc(f, textsafe.plain)
                colored = paint(tag.ljust(tw), _SEV_COLOR.get(f["severity"]), on=color)
                # A visible bullet per finding; evidence sits under it, deeper-indented.
                what = what_it_is(f.get("signature_id", ""), f.get("category", ""))
                out.append(f"    {MARKER['info']} {colored}  {what}  —  {loc}")
                if f.get("evidence"):
                    ev = _shown_evidence(f["evidence"], textsafe.quoted,
                                         composed=f.get("composed_evidence", False))
                    out.append(f"        found: {ev}")
                if f.get("refs"):
                    discard = f"`{textsafe.plain(_discard_command(r))}`"
                    out.append(f"        {_carried_by(f['refs'], discard, textsafe.plain)}")
                if f.get("fix_advice"):                          # actionable remediation
                    out.append(f"        {MARKER['detail']} fix: {textsafe.plain(f['fix_advice'])}")
                if f.get("reference"):
                    out.append(f"        {MARKER['detail']} details: {textsafe.plain(f['reference'])}")
    advised = [r for r in ordered if r.get("advisories")]
    if advised:
        total_adv = sum(len(r["advisories"]) for r in advised)
        out += ["", f"Dependency advisories ({total_adv}) — informational; do not affect the verdict"]
        if not detail:
            out.append("Per-advisory detail is in the full report (path below).")
        else:
            for r in advised:
                out += ["", f"  {textsafe.plain(r['target'])} — {len(r['advisories'])} advisor"
                            f"{'y' if len(r['advisories']) == 1 else 'ies'}"]
                for a in r["advisories"]:
                    loc = _loc(a, textsafe.plain)
                    out.append(f"    {MARKER['info']} [{a['severity']}]  "
                               f"{what_it_is(a.get('signature_id', ''), a.get('category', ''))}  —  {loc}")
                    if a.get("evidence"):
                        adv_ev = _shown_evidence(a["evidence"], textsafe.quoted,
                                                 composed=a.get("composed_evidence", False))
                        out.append(f"        {adv_ev}")
                    if a.get("fix_advice"):                      # how to actually fix it
                        out.append(f"        {MARKER['detail']} fix: {textsafe.plain(a['fix_advice'])}")
                    if a.get("reference"):
                        out.append(f"        {MARKER['detail']} details: {textsafe.plain(a['reference'])}")
    if s.get("suspicious"):
        out += ["", "SUSPECT: something to review by hand; saw does not report it as malware."]
    if s.get("residue"):
        out += ["", "residue: nothing here runs, but these files are not what the project would carry."]
    stored = _stored_payloads(payload)
    if stored:
        out += ["", "Stored in history:"] + [
            f"  {MARKER['warning']} {textsafe.plain(n, limit=_NOTE_LIMIT)}" for n in stored]
    notes = _coverage_notes(payload)
    if notes:
        out += ["", "Notes:"] + [
            f"  {MARKER['info']} {textsafe.plain(n, limit=_NOTE_LIMIT)}" for n in notes]
    out += ["", _host_note(payload, textsafe.plain)]
    return "\n".join(out) + "\n"


def _host_note(payload: dict[str, Any], escape) -> str:
    """Build the run's note on what its verdict covers on this machine. Takes the report payload
    and the escaping the sink applies to a path. Returns the note."""
    infected = bool(payload["summary"].get("infected"))
    found = _code_that_runs_here(payload) if infected else []
    return scan_host_note(infected=infected, local_loaders=[escape(f"{t}/{p}") for t, p in found],
                          folders=len({t for t, _ in found}) or 1, clean=_fully_clean(payload))


def _fully_clean(payload: dict[str, Any]) -> bool:
    """Tell whether a run scanned at least one target and every target was read and found clean.
    Takes the report payload. Returns the answer."""
    results = payload.get("results") or []
    return bool(results) and not any(r.get("error") or r.get("suspicious") or r.get("infected")
                                     or r.get("residue") for r in results)


def _code_that_runs_here(payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Name the confirmed findings, in folders on this machine, of a code loader or of other code that
    runs when the folder is opened, installed or built. Takes the report payload. Returns each one's
    folder and path."""
    paths: dict[tuple[str, str], None] = {}
    marked = runs_on_this_machine()
    for r in payload.get("results", []):
        if r.get("source") != "local":
            continue
        for f in r.get("findings", []):
            runs_here = f.get("category") == "code-loader" or f.get("signature_id") in marked
            if runs_here and f.get("confidence") == "confirmed":
                paths.setdefault((str(r.get("target") or "a folder"), f.get("path") or "an unnamed file"),
                                 None)
    return list(paths)


def _stored_payloads(payload: dict[str, Any]) -> list[str]:
    """Say what each target's history still stores with a payload. Takes the report payload.
    Returns one line per target that stores one, named by the target when there are several."""
    results = list(payload.get("results", []))
    stored = [(r.get("target") or "", r["stored_payload"]) for r in results if r.get("stored_payload")]
    return [text if len(results) == 1 else f"{target} — {text}" for target, text in stored]


def _coverage_notes(payload: dict[str, Any]) -> list[str]:
    """Coverage notes, named by the target that owes them when they are not true of every target.

    Notes used to be one flat deduped block. That was right when the only note was about
    node_modules and every repository carried it; a note about one named path lost the one thing
    that made it readable — which path. A note every target carries still needs no name.
    """
    results = list(payload.get("results", []))
    if not results:
        return []
    per_target = [(r.get("target") or "",
                   [n for n in dict.fromkeys(r.get("notes") or []) if n != r.get("stored_payload")])
                  for r in results]
    common = set(per_target[0][1])
    for _, notes in per_target[1:]:
        common &= set(notes)
    owners: dict[str, list[str]] = {}
    for target, notes in per_target:
        for note in notes:
            owners.setdefault(note, []).append(target)
    return [note if note in common or len(results) == 1 else f"{_named(owners[note])} — {note}"
            for note in owners]


def _named(targets: list[str]) -> str:
    """Name the targets a note is about. Takes them in order. Returns the first three, and how many
    more."""
    more = len(targets) - 3
    return ", ".join(targets[:3]) + (f" and {more} more" if more > 0 else "")


def _carried_by(refs, discard: str, encode) -> str:
    """Say which branches carry a finding in history. Takes their short names, the command that
    removes saw's fix branches as the surface shows it, and the surface's escaping. Returns the
    line, naming that command when only saw's own fix branches carry it."""
    from stayawake.bots.security.pr.branches import is_fix_branch
    named = _named([encode(ref) for ref in refs])
    if not all(is_fix_branch(ref) for ref in refs):
        return f"on: {named}"
    which = "saw's own fix branch; once the base branch is clean, remove it" if len(refs) == 1 \
        else "saw's own fix branches; once the base branch is clean, remove them"
    return f"only on: {named} — {which} with {discard}"


def _discard_command(result: dict[str, Any]) -> str:
    """Build the command that removes saw's fix branches from one target. Takes the target's
    result. Returns the command."""
    remote = " --remote" if result.get("source") == "remote" else ""
    return f"saw discard --branch{remote} {result.get('target') or '.'}"


_LOC_LIMIT = 300          # textsafe's own default; named here because `_loc` budgets against it

_URL_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                "-._~:/?#@!$&'*+,;=%")


def _md_url(value: str) -> str:
    """A clean http(s) URL bare so it stays clickable; anything else code-spanned.

    Bare was unsafe (a crafted `reference` injected markdown into the persisted report) and
    code-spanning everything cost the reader the link. Validating gives both."""
    text = str(value)
    if (text.startswith(("https://", "http://")) and len(text) <= 300
            and all(ch in _URL_SAFE for ch in text)):
        return text
    return textsafe.code(text)


def report_order(result: dict[str, Any]) -> tuple:
    """Worst-first: infected → suspect → error → clean, then most findings, then name.

    Module-level because BOTH renderers answer the same question, and the persisted bundle used to
    answer it differently — it listed targets in scan order, so an infected repository could sit
    below a clean one in the file kept as the record."""
    verdict = _verdict(result)
    return (verdict[0] if verdict else 4, -result["summary"]["total"], result["target"])


def _action_block(payload: dict[str, Any]) -> list[str]:
    """The flagged dependencies for the whole report. Takes the payload. Returns the Markdown
    block, empty when nothing flagged names a package."""
    groups = [g for r in payload["results"]
              for g in (r.get("findings", []), r.get("advisories", []))]
    actions = dependency_actions(*groups)
    if not actions:
        return []
    out = ["## Compromised dependencies", "", "```sh"]
    for title, group in (("known-malicious — remove and replace these", actions.malicious),
                         ("affected by an advisory — move off these", actions.vulnerable)):
        if group:
            out += [f"# {title}"] + markdown_lines(group, _ACTION_LIMIT) + [""]
    return out + ["```", "", WHAT_THEY_CHANGE_MARKDOWN, ""]


def render_markdown(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    out = [f"# Security scan — {payload['generated_at']}", "",
           *_action_block(payload),
           f"**{s['targets']} targets** · {s['infected']} infected · "
           f"{s.get('suspicious', 0)} suspicious · {s.get('residue', 0)} residue · "
           f"{s['findings']} findings ({s['critical']} critical, {s['high']} high)", "",
           "_Verdict: **infected**: malicious code is in this target. **suspicious**: something "
           "to review by hand; saw does not report it as malware. **residue**: nothing here "
           "runs, but this is not what the project would carry._", "",
           "| Target | Source | Status | Findings | Top severity |",
           "|--------|--------|--------|----------|--------------|"]
    for r in sorted(payload["results"], key=report_order):
        status = ("❌ INFECTED" if r["infected"]
                  else "🟡 SUSPICIOUS" if r.get("suspicious")
                  else "⚠️ error" if r["error"]
                  else "🧹 RESIDUE" if r.get("residue") else "✅ clean")
        out.append(f"| {textsafe.table_cell(r['target'])} | {textsafe.table_cell(r['source'])} | "
                   f"{status} | "
                   f"{r['summary']['total']} | {r['summary']['max_severity'] or '—'} |")
    out += ["", "## Findings", ""]
    any_f = False
    for r in sorted(payload["results"], key=report_order):
        if not r["findings"]:
            continue
        any_f = True
        out.append(f"### {textsafe.code(r['target'])}")
        for f in r["findings"]:
            loc = _loc(f, textsafe.code)
            out.append(f"- **[{f['severity']} {MARKER['meta']} {f.get('confidence', 'confirmed')}]** "
                       f"`{f['signature_id']}` — {loc}")
            out.append(f"  - {described(f['signature_id'], f.get('category', ''), f.get('description'))}")
            if f.get("evidence"):
                ev = _fmt_evidence(f["evidence"], textsafe.code,
                                   composed=f.get("composed_evidence", False))
                out.append(f"  - evidence: {ev}")
            if f.get("refs"):
                discard = textsafe.code(_discard_command(r))
                out.append(f"  - {_carried_by(f['refs'], discard, textsafe.code)}")
            if f.get("fix_advice"):                              # actionable remediation
                # code-span the advice: it embeds an unvalidated package name, and a bare Markdown
                # string would let `x](http://evil)` render as an active link (textsafe.code contract).
                out.append(f"  - **fix:** {textsafe.code(f['fix_advice'])}")
            if f.get("reference"):
                out.append(f"  - details: {_md_url(f['reference'])}")
        out.append("")
    if not any_f:
        unread = sum(1 for r in payload["results"] if r.get("error"))
        if not payload["results"]:
            out.append("_No targets scanned._")
        elif unread:
            out.append(f"_No findings in what was read; {unread} target(s) could not be scanned "
                       "and are not clean._")
        elif _fully_clean(payload):
            out.append("_No findings — all scanned targets are clean._")
        else:
            out.append("_No findings listed._")

    advised = [r for r in sorted(payload["results"], key=report_order) if r.get("advisories")]
    if advised:
        out += ["", "## Dependency advisories", "",
                "_Informational (ordinary CVEs on declared dependencies). These do **not** affect "
                "the verdict and never gate a scan._", ""]
        for r in advised:
            out.append(f"### {textsafe.code(r['target'])}")
            for a in r["advisories"]:
                loc = _loc(a, textsafe.code)
                out.append(f"- **[{a['severity']}]** `{a['signature_id']}` — {loc}")
                out.append(f"  - {described(a['signature_id'], a.get('category', ''), a.get('description'))}")
                if a.get("evidence"):
                    adv_ev = _fmt_evidence(a["evidence"], textsafe.code,
                                           composed=a.get("composed_evidence", False))
                    out.append(f"  - evidence: {adv_ev}")
                if a.get("fix_advice"):                          # how to actually fix it
                    out.append(f"  - **fix:** {textsafe.code(a['fix_advice'])}")   # code-span: see above
                if a.get("reference"):
                    out.append(f"  - details: {_md_url(a['reference'])}")
            out.append("")
    stored = _stored_payloads(payload)
    if stored:
        out += ["## Stored in history", ""]
        out += [f"- {textsafe.code(n)}" for n in stored] + [""]
    notes = _coverage_notes(payload)
    if notes:
        out += ["## Notes", ""]
        out += [f"- {textsafe.code(n)}" for n in notes] + [""]
    if out and out[-1] != "":
        out.append("")
    out += [_host_note(payload, textsafe.code), ""]
    return "\n".join(out) + "\n"
