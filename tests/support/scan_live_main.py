#!/usr/bin/env python3
"""Run main's `saw scan` with the arguments after `scan` on this process's own standard streams, the report's
moment pinned to the Rust probe's, and exit with its status."""
import sys
from unittest import mock

from stayawake.bots.security.service import run as scan_service
from stayawake.cli import dispatch

GENERATED_AT = "2026-12-15T12:00:00+00:00"


if __name__ == "__main__":
    with mock.patch.object(scan_service, "now_iso", lambda: GENERATED_AT):
        sys.exit(dispatch.main(["scan", *sys.argv[1:]]))
