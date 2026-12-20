"""Command-line interface for the starter CBOM scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cbom_scanner import __version__
from cbom_scanner.classify import classify
from cbom_scanner.cyclonedx import dumps_cbom
from cbom_scanner.report import render_cli, render_markdown
from cbom_scanner.scan import scan_targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-cbom",
        description=(
            "Scan certificates, keys, SSH material, TLS configs, and endpoints, "
            "then emit a CycloneDX CBOM and NIST PQC readiness summary."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pqc-cbom {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan files, directories, and optional TLS endpoints")
    scan.add_argument("paths", nargs="*", help="Files or directories to scan")
    scan.add_argument(
        "--offline",
        action="store_true",
        help="Use local fixtures only; do not open live TLS connections",
    )
    scan.add_argument(
        "--live",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="Live TLS endpoint to inspect (ignored with --offline)",
    )
    scan.add_argument(
        "--format",
        choices=("cli", "markdown", "json", "all"),
        default="cli",
        help="Output format (default: cli)",
    )
    scan.add_argument("-o", "--output", help="Write JSON CBOM to this file")
    scan.add_argument("--markdown-out", help="Write the Markdown summary to this file")

    classify_cmd = sub.add_parser("classify", help="Classify a single algorithm label")
    classify_cmd.add_argument("algorithm")
    classify_cmd.add_argument("--bits", type=int, default=None)
    return parser


def _write(path: str, content: str) -> None:
    Path(path).write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "classify":
        result = classify(args.algorithm, args.bits)
        json.dump(result.__dict__, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    if args.command == "scan":
        if not args.paths and not args.live:
            parser.error("scan requires at least one path or --live target")
        if args.offline and args.live:
            print("note: --offline ignores --live targets and uses local fixtures only", file=sys.stderr)
        findings = scan_targets(args.paths, offline=args.offline, live_targets=args.live)
        json_text = dumps_cbom(findings)
        markdown = render_markdown(findings)
        cli_text = render_cli(findings)

        if args.output:
            _write(args.output, json_text)
        if args.markdown_out:
            _write(args.markdown_out, markdown)

        if args.format == "json":
            sys.stdout.write(json_text)
        elif args.format == "markdown":
            sys.stdout.write(markdown)
        elif args.format == "all":
            sys.stdout.write(cli_text)
            sys.stdout.write("\n")
            sys.stdout.write(markdown)
            if not args.output:
                sys.stdout.write("\n")
                sys.stdout.write(json_text)
        else:
            sys.stdout.write(cli_text)
        return 0

    parser.error(f"unknown command {args.command}")
    return 2
