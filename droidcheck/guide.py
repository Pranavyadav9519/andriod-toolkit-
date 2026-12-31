"""Menu for beginners. Prints the real command before each step."""

import shutil
from datetime import date
from pathlib import Path

from . import evidence, iocs, report, seal
from .collect import CollectError, collect, owner_agrees
from .pair import pair_with_code, pair_with_qr, qr_problems
from .scanner import scan

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo-phone"

MENU = """
What do you want to do?

  1  Try a scan on a pretend phone (start here)
  2  Check my own phone
  3  See whether everything is installed
  4  Learn what the words mean
  5  Quit
"""

CONNECT_MENU = """
How do you want to connect?

  1  Wi-Fi, by scanning a QR code
  2  Wi-Fi, by typing the numbers the phone shows
  3  USB cable
  4  No connection, I have a bug report .zip from the phone
  5  Go back

For 1, 2 and 3, first turn on Developer options on the phone: open Settings, About phone,
and tap Build number seven times.
"""

WORDS = """
evidence       A copy of facts from the phone. The scan reads the copy, not the phone.
stalkerware    An app someone hides on your phone to follow you.
permission     Something you allowed an app to use, such as the camera.
accessibility  Lets an app read the screen and press buttons. Made for disabled people,
               and misused by spyware.
device admin   Lets an app lock the phone. It also makes the app harder to remove.
sideloaded     Installed from outside an app store, for example from a website.
indicator      A published clue that points to known spyware, such as an app's name.
certificate    A digital signature that shows which maker an app comes from.
adb            Android's official tool for talking to a phone from a computer.
seal           A signed list of every evidence file. It shows if something was changed later.
seal code      A short code for one seal. Keep it on paper, away from the computer.
pairing        Phone and computer agreeing, once, to trust each other.

CRITICAL       The app's name, maker or file is on the stalkerware list.
HIGH           Strong warning signs. Look at this app first.
MEDIUM, LOW    Weaker signs. Often a normal app that you know.

The longer guide is in docs/LEARN.md
"""


def guide():
    print("droidcheck looks for spyware traces on an Android phone that you own.")
    actions = {"1": demo, "2": check_phone, "3": show_setup, "4": lambda: print(WORDS)}
    while True:
        choice = choose(MENU, 5)
        if choice == "5":
            return 0
        try:
            actions[choice]()
        except (CollectError, evidence.EvidenceError, iocs.IndicatorError, OSError) as error:
            print("\nThat did not work: " + report.clean_lines(error))
        pause()


def choose(menu, last):
    print(menu)
    while True:
        try:
            answer = input("Type a number and press Enter: ").strip()
        except EOFError:
            return str(last)  # ctrl+d
        if answer in [str(number) for number in range(1, last + 1)]:
            return answer
        print(f"Please type a number from 1 to {last}.")


def pause():
    try:
        input("\nPress Enter to go back to the menu. ")
    except EOFError:
        pass


def command(text):
    print(f"\n>> This step on its own is: python3 -m droidcheck {text}\n")


def demo():
    print("\nThis phone is made up. Nothing here is about your own phone.")
    command("scan examples/demo-phone")
    show_scan(DEMO)


def check_phone():
    choice = choose(CONNECT_MENU, 5)
    if choice == "5":
        return
    if choice == "4":
        path = input("Path of the .zip file: ").strip().strip("'\"")
        command(f"scan {path}")
        show_scan(Path(path).expanduser())
        return

    if not owner_agrees():
        return
    serial = None
    if choice == "1":
        command("pair")
        serial = pair_with_qr()
    elif choice == "2":
        command("pair --code")
        serial = pair_with_code()
    else:
        print("\nOn the phone: Settings, Developer options, turn on USB debugging.")
        print("Plug in the cable. In VirtualBox also choose Devices, USB, and your phone.")
        input("Press Enter when that is done. ")

    folder = new_folder()
    command(f"collect {folder}")
    for problem in collect(folder, serial):
        print("Could not collect " + report.clean(problem))
    print(f"Saved the evidence in {folder}")
    seal_new(folder)

    command(f"scan {folder}")
    text = show_scan(folder)
    # next to the folder, a new file inside would break the seal
    saved = Path(f"report-{folder.name}.txt")
    saved.write_text(text, encoding="utf-8")
    print(f"\nThis report is saved in {saved}")
    print("Now turn debugging off again on the phone, in Developer options.")


def seal_new(folder, by=None, case=None):
    """Seal evidence that was just collected. It is still usable if that fails."""
    try:
        show_code(seal.seal(folder, by, case, collected_now=True))
    except (seal.SealError, OSError) as error:
        print("NOT SEALED: " + report.clean_lines(error))
        print(f"Fix that, then run: python3 -m droidcheck seal {folder}")


def show_code(code):
    print(f"\nSealed. Write this code on paper, with the date:\n\n  {code}\n")


def new_folder():
    base = f"my-phone-{date.today().isoformat()}"
    folder, number = Path(base), 2
    while folder.exists():
        folder, number = Path(f"{base}-{number}"), number + 1
    return folder


def show_scan(path):
    data = evidence.load(path)
    indicators = iocs.load_indicators(iocs.BUNDLED)
    text = report.as_text(scan(data, indicators), data)
    print(text, end="")
    return text


def show_setup():
    print("\nUSB cable, and Wi-Fi by typing numbers:")
    print("  ready" if shutil.which("adb") else "  - Run: sudo apt install adb")
    print("Wi-Fi by QR code:")
    problems = qr_problems()
    print("\n".join(f"  - {problem}" for problem in problems) or "  ready")
    print("Demo and bug report .zip:\n  ready")
    return 0
