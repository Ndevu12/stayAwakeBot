<h1 align="center">StayAwakeBot</h1>

<p align="center">
  <strong>Supply-chain worm hunting for developer machines and CI.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/stayawakebot/"><img alt="PyPI" src="https://img.shields.io/pypi/v/stayawakebot"></a>
  <a href="https://pypi.org/project/stayawakebot/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/stayawakebot"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="https://github.com/sponsors/Ndevu12"><img alt="Sponsor saw on GitHub" src="https://img.shields.io/badge/Sponsor%20saw-%E2%9D%A4-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white"></a>
</p>

<p align="center">
  <code>saw</code> is free and open source. If it protects your machines, your repositories or your
  organisation, consider <a href="https://github.com/sponsors/Ndevu12"><strong>sponsoring</strong></a> its development.
</p>

---

A single compromised dependency is how one package becomes an organisation-wide incident.
Self-propagating packages spread through installs, builds and merges — arriving with code you
asked for, and running before you ever read it.

**`saw` hunts them where they land**: repositories, lockfiles, installed packages, and the
machine's start-up surface. It runs offline, out of the box. It removes what it confirms, opens the
fix as a pull request, hardens the host and gates the merge.

| | |
| --- | --- |
| **Detect** | `saw scan` — repositories, lockfiles and installed dependency trees; read-only. `saw hook` — each clone, pull, switch, rebase and push. `saw audit` — this machine and a repository's branch protection, ending with a rotation-safety verdict. |
| **Remediate** | `saw fix` — clears a confirmed infection from your checkout and prepares the cleanup branch; `--pr` opens it as a pull request. `saw fix amend` replaces past commits that still carry the payload. `saw discard` undoes the branch. |
| **Prevent** | `saw harden` — protections on this machine, each checked once it is written. `saw guard` — the CI gate that blocks an infected merge. |
| **Advisories** | `saw db` — the offline advisory corpus for CVE and malicious-package matching. |

## Quick start

> **Prerequisites:** Python 3.11+ — see [Your first scan](https://saw-docs.ndevuspace.com/latest/tutorial/first-scan/).

```bash
pip install stayawakebot
```

Or the latest from source, which builds `saw` with [Rust](https://rustup.rs) 1.99 or newer:
```bash
pip install "stayawakebot @ git+https://github.com/Ndevu12/stayAwakeBot@main"
```

Then hunt. Each of these stands alone:

**Scan every repository under your home folder:**

```bash
saw scan
```

**Or only the folder you are in:**

```bash
saw scan .
```

**Or sweep every repository under a path:**

```bash
saw scan ~/dev
```

**Scan with your own allowlist**, rather than the packaged defaults:

```bash
saw scan --config config/security.yml
```

**Check the machine itself**, not a repository — credential hygiene and start-up entries:

```bash
saw audit
```

New here? `saw intro` is a 60-second tour, and `saw search "…"` finds the command you want.

> The distribution is published as **`stayawakebot`**; the security CLI is the terse **`saw`**
> command (see the [CLI reference](https://saw-docs.ndevuspace.com/latest/reference/cli/)).

## Gate the merge

**`saw guard` writes the CI gate, keeps it pinned, and proves branch protection requires it.**

Every repository you own should refuse an infected merge. `saw guard` writes that GitHub Actions
workflow, keeps it pinned, and proves it is enforced — for one repository or a whole organisation.
Each command below stands alone; reach for the one you need.

**Set it up.** Writes the gate here, for you to review and commit:

```bash
saw guard setup
```

**Or raise it as a pull request:**

```bash
saw guard setup --pr
```

**Check that a repository is actually guarded** — present, SHA-pinned, current, and *required*:

```bash
saw guard check
```

**Check a whole organisation**, failing if any repository lacks a required gate:

```bash
saw guard check --org your-org -f
```

`saw guard setup` *surgically pin-bumps* a gate that already exists rather than replacing it, and
never clobbers a workflow installed by some other means. `saw guard check` goes further than "is the
file there" — it verifies branch protection actually **requires** the check, because a gate that is
not required is decoration.

Both sweep many repositories at once (`--remote` / `--user` / `--org`), like `saw scan` and
`saw fix`. See the [CLI reference](https://saw-docs.ndevuspace.com/latest/reference/cli/guard/).

### The workflow, by hand

A minimal equivalent, if you would rather write it yourself than run `saw guard setup`. The
installed file is not identical — it also carries a weekly `pin-drift` job and prefers a
`GH_SECURITY_TOKEN` secret — so run `saw guard setup --dry-run` to see exactly what it would write.
Save it as `.github/workflows/worm-scan.yml`:

```yaml
name: Worm scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  saw-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          fetch-depth: 0

      - uses: Ndevu12/SAW_GUARD@7d3ef571f0094c223902fcfc500838abc46e1d7b
        with:
          version: '0.20.1'
          pr-comment: true
          upload-sarif: true
```

The scan only reads: `pull-requests: write` lets it say what it found on the pull request
(`pr-comment`), and `security-events: write` lets it put the findings in the Security tab
(`upload-sarif`). `saw guard setup` puts remediation in a second job, so write access exists only on
a run that already found something; see the CLI reference for the shape it installs. `fetch-depth: 0`
is required, because the scan reads the full history.

### About the pins

`Ndevu12/SAW_GUARD` ("SAW Guard") is the public Action — a thin wrapper that installs the
published `stayawakebot` scanner from PyPI.

**Pin every action by commit SHA**, including this one: a tag can be moved to point at different code
after you have reviewed it, a SHA cannot. Here `7d3ef571…` is SAW Guard v0.2.0 and `3d3c42e5…` is
`actions/checkout` v7.0.1. In production pin `version:` as well: it selects the `stayawakebot`
release from PyPI, 0.20.1 here, and otherwise tracks whatever is latest at run time.

Other inputs: `config-file` to supply your own allowlist, `fail-on` to choose the verdict that fails
the build (default `infected`), and `upload-sarif` to send findings to code scanning.
See [Harden a repository](https://saw-docs.ndevuspace.com/latest/how-to/harden-a-repo/).

## Run via Docker

Scan a mounted repository from the published image:

```bash
docker run --rm -v "$PWD:/repo:ro" ghcr.io/ndevu12/stayawakebot \
  saw scan /repo
```

To keep the report file too, mount a writable dir and run as your own user so the bind-mount is
writable:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" \
  ghcr.io/ndevu12/stayawakebot \
  saw scan /repo --reports-dir /repo/reports
```

Tags: `:latest`, `:X.Y.Z`, `:X.Y`, and `:sha-<commit>`. The image runs as a non-root user, is
built from the same wheel published to PyPI, and ships SLSA provenance + SBOM attestations.

## Also in the package

`stayawakebot` additionally ships a **health sentinel** — a URL/uptime availability monitor
(HTTP status, latency, TLS and keyword checks) run with `stayawake-health-check`. It is
independent of `saw` and shares only the packaging. See
[Configuration](https://saw-docs.ndevuspace.com/latest/reference/configuration/#the-uptime-monitor-configurlsyml).

```bash
stayawake-health-check --config config/urls.yml
```

## Documentation

**[saw-docs.ndevuspace.com](https://saw-docs.ndevuspace.com)** — the full documentation, searchable and versioned.

- [Documentation index](https://saw-docs.ndevuspace.com/latest/) — everything below, in one place
- [Your first scan](https://saw-docs.ndevuspace.com/latest/tutorial/first-scan/) — install, scan, read the verdict, act
- [Gate a repository](https://saw-docs.ndevuspace.com/latest/tutorial/gate-a-repo/) — from unguarded to a required check
- [CLI reference](https://saw-docs.ndevuspace.com/latest/reference/cli/) — every command and flag, documented once
- [Configuration](https://saw-docs.ndevuspace.com/latest/reference/configuration/) · [advisory DB](https://saw-docs.ndevuspace.com/latest/reference/advisory-db/)
- [Trust model](https://saw-docs.ndevuspace.com/latest/explanation/trust-model/) · [verdicts](https://saw-docs.ndevuspace.com/latest/explanation/verdicts/) · [fail closed](https://saw-docs.ndevuspace.com/latest/explanation/fail-closed/) · [safety envelope](https://saw-docs.ndevuspace.com/latest/explanation/safety-envelope/)
- [Credential hygiene](https://saw-docs.ndevuspace.com/latest/explanation/credential-hygiene/) — what a cached-credential finding means, and how to act on one safely
- [Harden a repository](https://saw-docs.ndevuspace.com/latest/how-to/harden-a-repo/) — the layered baseline for any repo
- [Contributing](CONTRIBUTING.md) — development setup and guidelines
- [Support](SUPPORT.md) — where to ask a question, file a bug, or report a false positive
- [Security policy](SECURITY.md) — how to report a security issue privately
- [Code of conduct](CODE_OF_CONDUCT.md) — what taking part here commits you to

## License

stayAwakeBot is open-source software licensed under the **[Apache License, Version 2.0](LICENSE)** —
free for any use, including in closed-source and commercial products, provided you preserve the
copyright and license notices. See [`LICENSE`](LICENSE) for the full text and [`NOTICE`](NOTICE) for
attribution.

