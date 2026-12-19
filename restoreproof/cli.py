"""Command line interface. JSON on stdout; diagnostics on stderr."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import zlib

from . import __version__
from .core import (
    DEFAULT_GZIP_LIMIT, CheckError, create_manifest, read_manifest, verify_manifest,
)


def positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify offline snapshot directories.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="emit a new manifest to stdout")
    create.add_argument("root")
    create.add_argument("--sqlite", action="append", default=[], metavar="RELATIVE_PATH")
    create.add_argument("--gzip", action="append", default=[], metavar="RELATIVE_PATH")
    verify = sub.add_parser("verify", help="compare a snapshot with an existing manifest")
    verify.add_argument("root")
    verify.add_argument("manifest")
    for command in (create, verify):
        command.add_argument("--gzip-limit", type=positive, default=DEFAULT_GZIP_LIMIT,
                             metavar="BYTES")
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            result = create_manifest(args.root, sqlite_paths=args.sqlite,
                                     gzip_paths=args.gzip, gzip_limit=args.gzip_limit)
        else:
            result = verify_manifest(args.root, read_manifest(args.manifest),
                                     gzip_limit=args.gzip_limit)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0 if args.command == "create" or result["verified"] else 1
    except (CheckError, OSError, EOFError, sqlite3.Error, zlib.error, RecursionError) as exc:
        print(f"restoreproof: {exc}", file=sys.stderr)
        return 2
