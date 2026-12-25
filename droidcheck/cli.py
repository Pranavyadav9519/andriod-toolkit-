"""The command line."""

import argparse
import sys
from pathlib import Path

from . import __version__, evidence, iocs, report
from .collect import CollectError, collect
from .pair import pair_with_code, pair_with_qr
from .scanner import scan


def build_parser():
    parser = argparse.ArgumentParser(
        prog="droidcheck",
        description="Look for spyware and stalkerware traces on an Android phone you own.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    link = commands.add_parser("pair", help="connect to a phone over Wi-Fi with a QR code")
    link.add_argument("--code", action="store_true", help="type a pairing code instead")

    get = commands.add_parser("collect", help="copy evidence from a connected phone")
    get.add_argument("output", help="new folder to save the evidence in")
    get.add_argument("--serial", help="which phone to use, when several are connected")

    check = commands.add_parser("scan", help="check a collected folder or a bug report .zip")
    check.add_argument("evidence", help="the folder or .zip to check")
    check.add_argument(
        "--iocs", action="append", default=[], metavar="FILE", help="extra STIX 2 indicator file"
    )
    check.add_argument("--json", metavar="FILE", help="also save the results as JSON")
    check.add_argument("--report", metavar="FILE", help="also save the report as text")
    return parser


def owner_agrees():
    print("Only continue if this is your phone, or its owner is with you and agrees.")
    try:
        answer = input('Type "yes" to continue: ')
    except EOFError:
        answer = ""
    if answer.strip().lower() == "yes":
        return True
    print("Stopped. The phone was not touched.")
    return False


def run_pair(args):
    if not owner_agrees():
        return 1
    serial = pair_with_code() if args.code else pair_with_qr()
    print(f"Connected to {serial}")
    print(f"Next: python3 -m droidcheck collect my-phone --serial {serial}")
    print("When you finish, turn Wireless debugging off on the phone.")
    return 0


def run_collect(args):
    if not owner_agrees():
        return 1
    for problem in collect(args.output, args.serial):
        print("Could not collect " + report.clean(problem), file=sys.stderr)
    print(f"Saved to {args.output}")
    print(f"Next: python3 -m droidcheck scan {args.output}")
    return 0


def run_scan(args):
    indicators, _ = iocs.load_indicators(iocs.BUNDLED)
    unused = []
    for path in args.iocs:
        extra, skipped = iocs.load_indicators(path)
        indicators |= extra
        if skipped:
            unused.append(f"{skipped} indicators in {path}: not app names, so not supported yet.")

    data = evidence.load(args.evidence)
    result = scan(data, indicators)
    result.not_checked += unused

    text = report.as_text(result, data)
    print(text, end="")
    if args.report:
        Path(args.report).write_text(text, encoding="utf-8")
    if args.json:
        Path(args.json).write_text(report.as_json(result, data), encoding="utf-8")
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return {"pair": run_pair, "collect": run_collect, "scan": run_scan}[args.command](args)
    except (CollectError, evidence.EvidenceError, iocs.IndicatorError, OSError, EOFError) as error:
        print("Error: " + report.clean(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130
