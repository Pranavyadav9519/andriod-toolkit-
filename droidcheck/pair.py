"""Connect to a phone over Wi-Fi, using Android's own Wireless debugging pairing.

The person holding the unlocked phone starts it: they open the pairing screen and scan
the QR code (or read out a six digit code). Nothing connects unless they do that.

What happens on the network, for the QR way:
1. We make up a random name and password and show them as a QR code.
2. The phone scans it, then announces that name on the local network, together with the
   address and port to pair at. This kind of announcement is called mDNS.
3. adb connects there and both sides prove that they know the password.
4. The phone also announces a second port for normal use, and adb connects to that.
"""

import re
import secrets
import string
import time

from .collect import CollectError, run_adb, run_tool

PAIRING = "_adb-tls-pairing._tcp"
CONNECT = "_adb-tls-connect._tcp"
WAIT = 120  # seconds to scan the code
WAIT_CONNECT = 20
PAUSE = 1

LETTERS = string.ascii_letters + string.digits
ADDRESS = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")


def new_secret(length):
    return "".join(secrets.choice(LETTERS) for _ in range(length))


def show_qr(name, password):
    # This layout is the one Android's scanner expects. The text goes in through stdin
    # so that the password does not show up in the list of running programs.
    text = f"WIFI:T:ADB;S:{name};P:{password};;"
    qr = run_tool("qrencode", ["-t", "UTF8", "-o", "-"], stdin=text)
    print(qr.decode("utf-8"), flush=True)


def announced(service):
    """Return [(name, ip, port)] for what phones on this network announce now."""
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
    # adb can report success as its exit code even when pairing failed.
    if "Successfully paired" not in output:
        raise CollectError("The phone refused the pairing. Open the pairing screen and try again.")


def connect(address):
    """Return the name adb uses for the connected phone."""
    output = run_adb(["connect", address]).decode("utf-8", errors="replace").strip()
    if not re.search(r"(^|\n)(already )?connected to ", output):
        raise CollectError(f"Paired, but could not connect: {output}")
    return address


def pair_with_qr():
    name, password = "droidcheck" + new_secret(8), new_secret(12)
    announced(PAIRING)  # fail now, not after the scan, if network discovery is missing
    print("On the phone: Settings, Developer options, Wireless debugging,")
    print("Pair device with QR code. Then scan this:\n")
    show_qr(name, password)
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
