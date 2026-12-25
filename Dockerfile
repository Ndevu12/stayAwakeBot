# syntax=docker/dockerfile:1
#
# StayAwakeBot container image. Goal of this channel (P3): remove the Python 3.14 install
# barrier from the host — you need only Docker, not a 3.14 toolchain — while keeping the
# project's supply-chain posture (digest-pinned base, non-root, hermetic build).
#
# Base is pinned by DIGEST, never a mutable tag (same doctrine as the SHA-pinned Actions).
# Refresh the digest deliberately:  docker buildx imagetools inspect python:3.14-slim
# Refresh it in every release PR: the pin is fixed, the advisory feed is not. Multi-arch index digest.
ARG PYTHON_IMAGE=python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

# ───────────────────────── runtime: slim, non-root, package only ────────────────────────
FROM ${PYTHON_IMAGE} AS runtime

LABEL org.opencontainers.image.source="https://github.com/Ndevu12/stayAwakeBot" \
      org.opencontainers.image.description="StayAwakeBot — supply-chain worm hunter + uptime sentinel" \
      org.opencontainers.image.licenses="Apache-2.0"

# Debian security updates are applied at build time: the digest-pinned base lags upstream rebuilds,
# and the release gate refuses to publish an image carrying a fixable CRITICAL or HIGH.
# saw reads a repository through git and downloads advisories through curl; the base holds neither.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends curl git; \
    rm -rf /var/lib/apt/lists/*

# The scanner only ever reads code and never needs root; run as an unprivileged user, and install
# the wheel into a user-owned virtualenv so pip runs as `sentinel`, never root. pip itself is then
# dropped — nothing installs at run time — with `test -d` first so a layout change fails loudly.
RUN set -eux; \
    useradd --create-home --uid 10001 sentinel; \
    python -m venv /opt/venv; \
    chown -R sentinel:sentinel /opt/venv; \
    base_site="$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"; \
    test -d "$base_site/pip"; \
    rm -rf "$base_site/pip" "$base_site"/pip-*.dist-info \
           "$(python -c 'import ensurepip, os; print(os.path.dirname(ensurepip.__file__))')" \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*
ENV PATH=/opt/venv/bin:$PATH

# Dependencies come from the lock, verified by hash, NOT resolved fresh at build time. Without
# this the image installs whatever PyPI serves that minute: two builds of one commit differ, and a
# poisoned release of any dependency enters the image unnoticed — the exact attack this tool exists
# to detect. --require-hashes makes pip refuse anything whose SHA-256 does not match the lock.
COPY --chown=sentinel:sentinel requirements.lock /tmp/
# saw itself is the release's own Linux wheel, placed in dist/ by whoever builds the image: the
# release pipeline passes the wheel it built and attested, the drift check the latest release.
COPY --chown=sentinel:sentinel dist/ /tmp/wheels/

USER sentinel
# --no-deps on the wheel is load-bearing: dependencies are the lock's job, and the wheel must not be
# able to pull in anything unpinned alongside it.
RUN set -eux; \
    pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock; \
    wheel="$(ls /tmp/wheels/stayawakebot-*-manylinux_*_"$(uname -m)".whl)"; \
    test "$(printf '%s\n' "$wheel" | wc -l)" -eq 1; \
    pip install --no-cache-dir --no-deps "$wheel"; \
    rm -rf /tmp/wheels /tmp/requirements.lock; \
    venv_site="$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"; \
    test -d "$venv_site/pip"; \
    rm -rf "$venv_site/pip" "$venv_site"/pip-*.dist-info \
           /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.*

# Build-time proof that the image scans: the CLI runs with pip gone, saw downloads its advisories and
# reads a repository of two commits to the end. A scan that is not complete and clean fails the build.
RUN set -eux; \
    saw --version; \
    work="$(mktemp -d)"; \
    export HOME="$work" STAYAWAKE_REPORTS_DIR="$work/reports"; \
    git init -q -b main "$work/repository"; \
    cd "$work/repository"; \
    for number in 1 2; do \
        echo "$number" > notes.txt; \
        git add notes.txt; \
        git -c user.name=build -c user.email=build@example.invalid commit -q -m "commit $number"; \
    done; \
    saw db update --ecosystem pypi; \
    saw scan "$work/repository" --require-db --no-stream; \
    cd /; \
    rm -rf "$work"

WORKDIR /repo

# A bare `saw scan` persists nothing; reports are written only when you ask for them with
# `-d/--reports-dir` (or via this var, which supplies the default for that flag). This points
# at a container-internal path the runtime user can always write — a host bind-mount
# (e.g. -v "$PWD:/repo:ro") is owned by the host uid and isn't writable by `sentinel`, so the
# verdict (exit code) shouldn't depend on persisting a report there. Report writing also
# degrades gracefully if the chosen dir turns out unwritable.
ENV STAYAWAKE_REPORTS_DIR=/tmp/stayawake

# Mount the repository to scan at /repo (read-only is fine for scanning), e.g.:
#   docker run --rm -v "$PWD:/repo:ro" ghcr.io/ndevu12/stayawakebot \
#     saw scan --local
# `saw scan` exits non-zero when infected (the exit code is the verdict), so it gates CI
# directly. To keep a report on the host, mount a writable dir and run as your own uid so the
# bind-mount is writable:
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" \
#     ghcr.io/ndevu12/stayawakebot saw scan --local --reports-dir /repo/reports
# The package ships `saw`, the same program as `stayawake`, and `saw-mcp` and `saw-git-standin`, so
# there is no single ENTRYPOINT — name the command you want. A bare `docker run` prints the saw CLI help.
CMD ["saw", "--help"]
