# How it works

## The idea behind MVT

MVT does not watch a phone. It examines a copy of the phone's data afterwards, the way a
detective examines a room. The work happens in four steps:

1. **Collect.** Someone makes a copy: an iPhone backup, an Android bug report, or a
   collection made with AndroidQF, a separate tool.
2. **Parse.** One small module per kind of data, which MVT calls an artifact, turns raw text
   or databases into tidy records. There is a module for text messages, one for installed
   apps, one for browser history, and so on.
3. **Compare.** The records are compared with **indicators of compromise** (IOCs). These are
   published clues such as a spyware app's name, a web address it contacts, or a file's
   fingerprint. They are shared in a common format named STIX 2.
4. **Report.** Matches become alerts, from informational up to critical. Records are also
   saved as JSON, and events are merged into a timeline.

The key design choice is that every module has the same shape. That is why MVT can hold many
of them, and why adding one does not disturb the others.

## How the data travels

| Way | Path | Does it cross a network? |
| --- | --- | --- |
| Bug report | The phone writes a .zip and you move it to the computer | Only if you share it that way |
| USB | Phone, cable, adb on the computer | No |
| Wi-Fi with QR | Phone, your router, adb on the computer | Yes, your own Wi-Fi only |

With USB and Wi-Fi the conversation is the same. The computer runs `adb`. The phone runs a
matching service named `adbd`, which only listens while debugging is on. droidcheck asks
questions, such as `dumpsys package`, and adb brings back the answers. For each app you
installed, it also reads the small part of the file that holds the maker's certificate.

The QR code carries no phone data. It only holds a random name and password for pairing:

```
computer                                   phone
   | shows QR: name + password  ------------> | you scan it
   | <--- "that name is at 192.168.1.20:37001"| announcement on the Wi-Fi (mDNS)
   | ---- pair, both prove the password ----> | port 37001, used once
   | <--- "connect at 192.168.1.20:37002" ----| second announcement
   | ---- dumpsys package ------------------> | port 37002, encrypted (TLS)
   | <--- the list of apps -------------------|
```

A packet is a small piece of that traffic. The router passes each one between the two
addresses, and the port number says which program it is for. To watch it happen on your own
network, open Wireshark on Kali, choose your network card, and pair. The filter `mdns` shows
the announcements. The filter `ip.addr == ` followed by your phone's address shows the rest.
You can read the announcements, but the app list is encrypted.

There is no companion app, because Android has this pairing built in. An ordinary app also
could not collect as much: `dumpsys` output is closed to normal apps.

## How droidcheck is built

```
phone ──> evidence.py ──> parsers/ ──> modules/ ──> report.py
          (raw text)      (records)    (findings)   (text, JSON)
                                          ^
                                       iocs.py
```

| File | Job |
| --- | --- |
| `cli.py` | Reads your command and calls the rest |
| `guide.py` | The menu for beginners |
| `pair.py` | Connects to a phone over Wi-Fi with a QR code |
| `collect.py` | Copies evidence from a phone with adb |
| `apk.py` | Reads which maker signed an app file |
| `evidence.py` | Opens a collected folder or a bug report, so later steps see the same thing |
| `parsers/` | Turns Android's text into Python objects, without judging them |
| `iocs.py` | Loads indicators from STIX 2 files |
| `modules/` | The checks. Each takes a `Phone` and returns findings |
| `scanner.py` | Runs every check and sorts the findings |
| `report.py` | Writes the result |

## Why it is built this way

**Collecting and checking are separate.** You can check the same evidence again next month
with a newer list, without the phone. `collect` also stores a SHA-256 fingerprint of each
file, so a scan notices if the evidence was changed later.

**Parsers and checks are separate.** If Android changes its text layout, you fix a parser. If
you disagree with a rating, you change a check. You never have to do both.

**"Not checked" is different from "nothing found".** When a parser does not recognise the text
it returns `None`, and the report says so. A security tool that fails silently is worse than
no tool, because it gives false comfort.

**Text from the phone is not trusted.** An app could put terminal control codes in its data to
hide lines of your report, so `report.py` removes them.

**There are no extra packages.** Everything uses Python's standard library, so it runs on Kali
as it is.

**Names are easy to change, certificates are not.** Every Android app is signed by its maker,
and an update must carry the same signature. Spyware that changes its name usually keeps its
certificate, so `known-spyware` compares both, plus the exact file.

## A good order to read the code

1. `modules/known_spyware.py`, the simplest check
2. `parsers/packages.py`, next to `examples/demo-phone/packages.txt`
3. `modules/risky_access.py`, mainly the `rate` function
4. `scanner.py`, which ties it together

First exercise: change `MANY_FOR_STORE` from 5 to 1, run the demo again, and see what
changes. Then run the tests and see which one notices.

## What to build next

1. **Phone settings.** Report when Play Protect is off or updates are old.
2. **Hidden apps.** Find apps that have no icon, a common stalkerware trick.
3. **Timeline.** List installs by date, to answer "what appeared that week?"
4. **iPhone backups.** Read the backup's databases. This is the largest step.
