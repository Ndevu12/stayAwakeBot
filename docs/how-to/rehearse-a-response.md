---
description: Try your whole path from a scan to the alert and the cleanup with saw's harmless test marker, a line of text that every scan reports.
---

# Rehearse your response

saw has a harmless test marker: one line of text that does nothing and contacts nothing. Every scan
reports a file that holds it as an infection, so you can try your gate, your alerts and your cleanup
without real malware.

## Put the marker in a file

On a branch of its own:

```bash
printf '%s%s\n' 'SAW-HARMLESS-TEST-MARKER-' 'b7e41c9a5d2f4e68' > rehearsal.txt
git add rehearsal.txt && git commit -m "Rehearse our response"
```

The file can have any name, and the marker can stand anywhere in it. The command joins the marker from
its two parts. Write it in two parts in your own documentation too, and a scan of that stays clean.

## See it reported

```bash
saw scan .
```

The verdict is `infected`, and the finding is `harmless-test-marker`. With `--json`, the finding holds
`"test": true`, so an alert can say that this is a rehearsal. A finding without it is a real one: the
marker never changes or hides another finding, even in the same file.

saw's [git hooks](scan-on-clone.md) and the [CI gate](gate-ci.md) report the marker as well.

## Clean up

Remove the file and commit. `saw fix` reads the marker like any other text: it leaves it where it is,
and says that a repository with nothing else in it is clean. A past commit that held the marker does
not count as an infection.
