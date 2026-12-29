"""Connect over Wi-Fi with Android's wireless debugging.

1. show a QR code with a random name and password
2. the phone scans it and announces that name over mDNS, with an ip and port
3. adb pairs there using the password
4. the phone announces a second port, adb connects to that
"""

import re
import secrets
import shutil
import socket
import string
import sys
import time

from .collect import CollectError, run_adb, run_tool

PAIRING = "_adb-tls-pairing._tcp"
CONNECT = "_adb-tls-connect._tcp"
WAIT = 120  # seconds
WAIT_CONNECT = 20
PAUSE = 1

LETTERS = string.ascii_letters + string.digits
# program: apt package
QR_TOOLS = {"adb": "adb", "qrencode": "qrencode", "avahi-browse": "avahi-daemon avahi-utils"}
CODE_WAY = "No QR code needed for this way: python3 -m droidcheck pair --code"
ADDRESS = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")


def qr_problems():
    """What would stop the QR code from working, and how to fix it."""
    problems = []
    missing = [package for tool, package in QR_TOOLS.items() if not shutil.which(tool)]
    if missing:
        problems.append("Some programs are missing. Run: sudo apt install " + " ".join(missing))
    if shutil.which("avahi-browse"):
        try:
            announced(PAIRING)
        except CollectError:
            problems.append(
                "The service that finds phones on the Wi-Fi is off. "
                "Run: sudo systemctl start avahi-daemon"
            )
    if own_address().startswith("10.0.2."):
        problems.append(
            "Kali cannot see your Wi-Fi, because VirtualBox is in NAT mode. In VirtualBox open "
            "Settings, Network, set Attached to: Bridged Adapter, then restart Kali."
        )
    return problems


def own_address():
    """Our IP on the network. UDP connect only picks a route, nothing is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))  # TEST-NET, never a real host
            return probe.getsockname()[0]
        except OSError:
            return ""


def new_secret(length):
    return "".join(secrets.choice(LETTERS) for _ in range(length))


def show_qr(name, password):
    # format Android expects, sent over stdin to keep the password out of ps
    text = f"WIFI:T:ADB;S:{name};P:{password};;"
    # these set their own colors, so it scans on light themes too
    unicode_ok = (sys.stdout.encoding or "").lower().replace("-", "") == "utf8"
    style = "ANSIUTF8" if unicode_ok else "ANSI"
    qr = run_tool("qrencode", ["-t", style, "-o", "-"], stdin=text)
    print(qr.decode("utf-8"), flush=True)


def announced(service):
    """mDNS services on the network as (name, ip, port)."""
    output = run_tool(
        "avahi-browse",
        ["--resolve", "--parsable", "--terminate", "--no-db-lookup", service],
        package="avahi-daemon avahi-utils",
    )
    found = []
    for line in output.decode("utf-8", errors="replace").splitlines():
        parts = line.split(";")
        if len(parts) >= 9 and parts[0] == "=" and parts[2] == "IPv4":
            if ADDRESS.fullmatch(f"{parts[7]}:{parts[8]}"):
                found.append((parts[3], parts[7], parts[8]))
    return found


def wait_for(service, matches, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for name, ip, port in announced(service):
            if matches(name, ip):
                return ip, port
        time.sleep(PAUSE)
    return None


def pair(address, password):
    output = run_adb(["pair", address], stdin=password + "\n").decode("utf-8", errors="replace")
    # adb exits with 0 even if pairing failed
    if "Successfully paired" not in output:
        raise CollectError("The phone refused the pairing. Open the pairing screen and try again.")


def connect(address):
    output = run_adb(["connect", address]).decode("utf-8", errors="replace").strip()
    if not re.search(r"(^|\n)(already )?connected to ", output):
        raise CollectError(f"Paired, but could not connect: {output}")
    return address


def pair_with_qr():
    name, password = "droidcheck" + new_secret(8), new_secret(12)
    problems = qr_problems()
    if problems:
        raise CollectError(
            "The QR code cannot work yet. Fix this first:\n"
            + "\n".join(f"  - {problem}" for problem in problems)
            + f"\n{CODE_WAY}"
        )
    print("On the phone: Settings, Developer options, Wireless debugging,")
    print("Pair device with QR code. Then scan this")
    print("with the phone. If it is cut off, make this window bigger or press Ctrl and minus.\n")
    show_qr(name, password)
    print("Can't see a QR code? Press Ctrl+C, then run: python3 -m droidcheck pair --code")
    print(f"Waiting up to {WAIT} seconds. Press Ctrl+C to stop.", flush=True)

    found = wait_for(PAIRING, lambda seen, _: seen == name, WAIT)
    if not found:
        raise CollectError(
            "The phone did not answer. It must be on the same Wi-Fi as this computer. A "
            'virtual machine needs its network set to "Bridged Adapter". '
            "You can also try: python3 -m droidcheck pair --code"
        )
    phone_ip, port = found
    pair(f"{phone_ip}:{port}", password)

    found = wait_for(CONNECT, lambda _, ip: ip == phone_ip, WAIT_CONNECT)
    if not found:
        raise CollectError(
            "Paired, but the phone did not say where to connect. Run: adb connect with the "
            "IP address and port shown on the Wireless debugging screen."
        )
    return connect(":".join(found))


def ask_address(question):
    answer = input(question).strip()
    if not ADDRESS.fullmatch(answer):
        raise CollectError(f"{answer!r} is not an address like 192.168.1.20:37123.")
    return answer


def pair_with_code():
    print("On the phone: Settings, Developer options, Wireless debugging,")
    print("Pair device with pairing code. Keep that window open.")
    address = ask_address("IP address and port in that window: ")
    code = input("Pairing code in that window: ").strip()
    if not re.fullmatch(r"\d{6}", code):
        raise CollectError("The pairing code has six digits.")
    pair(address, code)
    print("Paired. Now close that window. The main Wireless debugging screen shows a")
    print("different port.")
    return connect(ask_address("IP address and port on the main screen: "))
