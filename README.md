# droidcheck

droidcheck looks for spyware and stalkerware traces on an Android phone. It is a small,
readable tool inspired by [MVT](https://github.com/mvt-project/mvt), written from scratch.

Use it only on your own phone, or with the owner's clear agreement. It only reads. It
installs nothing on the phone, changes nothing, and sends nothing over the internet.

**New to this? Read [docs/LEARN.md](docs/LEARN.md).** It explains every command and the order
to use them in.

## Try it now, without a phone

You need git and Python 3.11 or newer, which current Kali already has.

```bash
git clone https://github.com/Pranavyadav9519/andriod-toolkit-.git droidcheck
cd droidcheck
python3 -m droidcheck
```

That opens a menu. Type `1` to scan a made-up phone. The scan should show one CRITICAL finding and several others.

## Check a real phone

### Option A: bug report (no cable setup, easiest from a virtual machine)

1. On the phone, open Settings, About phone, and tap **Build number** seven times.
2. Open Developer options and tap **Take bug report**. It takes a few minutes.
3. Share the .zip to your computer, then scan it:

```bash
python3 -m droidcheck scan bugreport.zip
```

A bug report holds a lot of private data. Do not post it online, and delete it when done.

### Option B: USB cable

This checks more than a bug report does, and copies less: the app list, three access lists,
and a fingerprint and maker's certificate for each app you installed. The apps stay on the phone.

```bash
sudo apt install adb
python3 -m droidcheck collect my-phone
python3 -m droidcheck scan my-phone --report report.txt --json report.json
```

Turn on **USB debugging** in Developer options first, and accept the prompt on the phone.
In VirtualBox, also pass the phone to Kali with the menu Devices, USB. Turn USB debugging
off again when you finish.

### Option C: Wi-Fi, with a QR code

Needs Android 11 or newer, and no cable. It copies the same data as option B.

```bash
sudo apt install adb qrencode avahi-daemon avahi-utils
sudo systemctl start avahi-daemon
python3 -m droidcheck pair
```

1. In VirtualBox, first open Settings, Network, and set "Attached to" to **Bridged Adapter**.
   Kali must be on the same Wi-Fi network as the phone.
2. On the phone, open Developer options, **Wireless debugging**, turn it on, and tap
   **Pair device with QR code**. Scan the code in your terminal.
3. Run the `collect` command that droidcheck prints, then `scan my-phone`.
4. When you finish, turn Wireless debugging off. To remove the pairing too, tap this
   computer under Wireless debugging and choose Forget.

If the QR code gets no answer, use `python3 -m droidcheck pair --code` and type in the
numbers the phone shows. Use a home network you trust, not public Wi-Fi.

## What it checks

| Check | Question it answers |
| --- | --- |
| `known-spyware` | Is an app's name, maker's certificate or exact file on the public Echap list? |
| `risky-access` | Does an app hold the mix of access that spyware needs? |

How `risky-access` rates an app:

| Where the app came from | What it can do | Severity |
| --- | --- | --- |
| Outside a store | Accessibility, or 3 or more kinds of private data | HIGH |
| Outside a store | Device admin or notification access | MEDIUM |
| Outside a store | 1 or 2 kinds of private data | LOW |
| App store | Accessibility | MEDIUM |
| App store | Device admin, notification access, or 5 or more kinds of private data | LOW |

The kinds of private data are text messages, call history, contacts, microphone, camera and
location. Only permissions that were actually granted count.

## What a result means

- **A finding is a lead, not proof.** A password manager uses accessibility, and a smartwatch
  app reads notifications. Ask whether you know the app and turned that access on yourself.
- **No findings does not mean the phone is clean.** Advanced spyware such as Pegasus does not
  show up as an app. New spyware may not be on the list yet, and
  a phone that spyware fully controls can lie to any tool.
- Apps that came with the phone are only compared by name. Their files and access are not
  checked.
- Read the **NOT CHECKED** part. It lists what the scan could not see.

If you think someone is spying on you, do not remove the app yet. Removal can alert them and
destroys evidence. Get help from a safe device first: <https://stopstalkerware.org>

Evidence folders and reports hold private data. `.gitignore` keeps the names used above out of
git. If you pick other names, keep them outside this folder.

## More

- [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md): how MVT works, how this tool is built, and
  what to build next
- Run the tests: `python3 -m unittest`
- Refresh the stalkerware list: `python3 tools/update_iocs.py`

The stalkerware list comes from the
[Echap association](https://github.com/AssoEchap/stalkerware-indicators), CC BY 4.0.
