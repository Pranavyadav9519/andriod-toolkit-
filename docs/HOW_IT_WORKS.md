# How it works

## MVT

MVT doesn't watch a phone live. It works on a copy of the phone's data:

1. Collect: an iPhone backup, an Android bug report or an AndroidQF dump.
2. Parse: one module per data type (SMS, apps, browser history...) turns it into records.
3. Compare: records are checked against indicators of compromise (IOCs), such as known package
   names, domains and file hashes, shared as STIX 2 files.
4. Report: matches become alerts, and everything is saved as JSON.

droidcheck does the same steps for Android apps only.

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

No app is needed on the phone. Android has this pairing built in, and normal apps can't read
`dumpsys` anyway.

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
| `seal.py` | Signs the evidence, and checks that it was not changed |
| `redteam.py` | Attacks the seal on copies of the demo phone |
| `parsers/` | Turns Android's text into Python objects |
| `iocs.py` | Loads indicators from STIX 2 files |
| `modules/` | The checks. Each takes a `Phone` and returns findings |
| `scanner.py` | Runs every check and sorts the findings |
| `report.py` | Writes the result |

## Design notes

- Collecting and scanning are separate, so old evidence can be scanned again with a newer list.
- `manifest.json` has SHA-256 hashes too, but anyone who edits a file can edit them as well. The
  seal is signed, so that no longer works.
- Parsers don't rate anything and checks don't parse anything. If Android changes its output, only
  a parser needs fixing.
- A parser returns `None` when it doesn't know the format, and the report lists it under NOT
  CHECKED. Otherwise a broken parser would look like a clean phone.
- An app update has to be signed with the same certificate as the old version. That's why the
  certificate is a better clue than the package name.
- Text from the phone isn't trusted. Control characters are removed before printing.

## The seal

`seal.txt` has two parts: a list of every file with its size and SHA-256, plus the case, name and
time, and then an Ed25519 signature of that list. A bug report gets its own `bugreport.zip.seal`.

`verify` asks three questions:

1. Was the list signed by a key I trust? The trusted key is never read from the evidence, or a
   fake seal could bring its own.
2. Do the files match the list? Missing, extra and linked files count as changes.
3. Is the seal code the one on paper? The code is the start of the list's SHA-256. This is the
   only check that helps after a stolen key or a swapped folder.

The signing is done by `ssh-keygen`, because Python can't sign without extra packages and
writing our own cryptography would be a mistake.

## Reading the code

1. `modules/known_spyware.py`, the simplest check
2. `parsers/packages.py`, next to `examples/demo-phone/packages.txt`
3. `modules/risky_access.py`, mainly the `rate` function
4. `scanner.py`, which ties it together

Try this: change `MANY_FOR_STORE` from 5 to 1, run the demo again, and see what
changes. Then run the tests and see which one notices.

## To do

1. **Phone settings.** Report when Play Protect is off or updates are old.
2. **Hidden apps.** Find apps that have no icon, a common stalkerware trick.
3. **Timeline.** List installs by date, to answer "what appeared that week?"
4. **iPhone backups.** Read the backup's databases. This is the largest step.
