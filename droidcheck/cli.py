import argparse
import sys
from pathlib import Path

from . import __version__, evidence, iocs, redteam, report, seal
from .collect import CollectError, collect, owner_agrees
from .guide import guide, seal_new, show_code, show_setup
from .pair import pair_with_code, pair_with_qr
from .scanner import scan


EXAMPLES = """\
new here? run it with no command and follow the menu:
  python3 -m droidcheck

or do the steps yourself, in this order:
  python3 -m droidcheck setup              1. see what is missing
  python3 -m droidcheck pair               2. connect the phone
  python3 -m droidcheck collect my-phone   3. copy the evidence into a new folder
  python3 -m droidcheck scan my-phone      4. check it and read the report
  python3 -m droidcheck verify my-phone    5. later, see if anyone changed it

to learn what everything means, read docs/LEARN.md
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="droidcheck",
        description="Look for spyware and stalkerware traces on an Android phone you own.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.add_parser("guide", help="menu that walks you through every step (the default)")
    commands.add_parser("setup", help="see which programs are missing and how to get them")

    link = commands.add_parser("pair", help="connect to a phone over Wi-Fi with a QR code")
    link.add_argument("--code", action="store_true", help="type a pairing code instead")

    get = commands.add_parser("collect", help="copy evidence from a connected phone")
    get.add_argument("output", help="new folder to save the evidence in")
    get.add_argument("--serial", help="which phone to use, when several are connected")
    add_seal_options(get)

    close = commands.add_parser("seal", help="seal a folder or file so later changes show up")
    close.add_argument("evidence", help="the folder or file to seal")
    add_seal_options(close)

    test = commands.add_parser("verify", help="check that sealed evidence was not changed")
    test.add_argument("evidence", help="the folder or file to check")
    test.add_argument("--code", help="the seal code you wrote down")
    add_key_option(test)

    commands.add_parser("redteam", help="attack the seal on demo data and see what it catches")

    check = commands.add_parser("scan", help="check a collected folder or a bug report .zip")
    check.add_argument("evidence", help="the folder or .zip to check")
    check.add_argument(
        "--iocs", action="append", default=[], metavar="FILE", help="extra STIX 2 indicator file"
    )
    add_key_option(check)
    check.add_argument("--json", metavar="FILE", help="also save the results as JSON")
    check.add_argument("--report", metavar="FILE", help="also save the report as text")
    return parser


def add_seal_options(parser):
    parser.add_argument("--by", metavar="NAME", help="who seals it (default: your user name)")
    parser.add_argument("--case", metavar="NUMBER", help="case number to put in the seal")


def add_key_option(parser):
    parser.add_argument("--key", metavar="FILE", help="public key of the person who sealed it")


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
    seal_new(args.output, args.by, args.case)
    print(f"Next: python3 -m droidcheck scan {args.output}")
    return 0


def run_seal(args):
    show_code(seal.seal(args.evidence, args.by, args.case))
    return 0


def run_verify(args):
    if not Path(args.evidence).exists():
        raise seal.SealError(f"There is no folder or file named {args.evidence}.")
    result = seal.check(args.evidence, args.key, args.code)
    print(report.seal_line(result))
    if result.state != seal.GOOD:
        print("\nDo not rely on this evidence:" if result.state != seal.UNSEALED else "")
        for problem in result.problems:
            print("  - " + report.clean(problem))
        return 1
    print(f"Files checked: {len(result.statement['files'])}, none changed, added or deleted.")
    if args.code:
        print("The seal code matches the one you wrote down.")
    else:
        print(f"Seal code: {result.code}")
        print("Compare it with the code on paper. If it differs, the evidence was swapped.")
    return 0


def run_scan(args):
    indicators = iocs.load_indicators(iocs.BUNDLED)
    unused = []
    for path in args.iocs:
        extra = iocs.load_indicators(path)
        indicators.add(extra)
        if extra.unused:
            unused.append(f"{extra.unused} indicators in {path}: of a kind not supported yet.")

    data = evidence.load(args.evidence, args.key)
    result = scan(data, indicators)
    result.not_checked += unused

    text = report.as_text(result, data)
    print(text, end="")
    if args.report:
        Path(args.report).write_text(text, encoding="utf-8")
    if args.json:
        Path(args.json).write_text(report.as_json(result, data), encoding="utf-8")
    return 0


COMMANDS = {
    None: lambda args: guide(),
    "guide": lambda args: guide(),
    "setup": lambda args: show_setup(),
    "pair": run_pair,
    "collect": run_collect,
    "scan": run_scan,
    "seal": run_seal,
    "verify": run_verify,
    "redteam": lambda args: redteam.run(),
}


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (
        CollectError, evidence.EvidenceError, iocs.IndicatorError, seal.SealError, OSError, EOFError
    ) as error:
        print("Error: " + report.clean_lines(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130
