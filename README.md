# droidcheck

Checks an Android phone (8 or newer) for spyware and stalkerware. Runs on Kali, needs Python 3.11+ and no
Python packages.

Only use it on your own phone, or if the owner agrees. It doesn't install or change anything on
the phone, and nothing is sent over the internet.

## Quick start

```bash
git clone https://github.com/Pranavyadav9519/andriod-toolkit-.git droidcheck
cd droidcheck
python3 -m droidcheck
```

This opens a menu. Pick `1` to scan a fake demo phone first.

New to the terminal? Start with [docs/LEARN.md](docs/LEARN.md).

## Scan a real phone

Turn on Developer options first: Settings > About phone > tap **Build number** 7 times.

**USB**

```bash
sudo apt install adb
python3 -m droidcheck collect my-phone
python3 -m droidcheck scan my-phone
```

Turn on USB debugging and accept the prompt on the phone. In VirtualBox, pass the phone to Kali
with Devices > USB.

**Wi-Fi with a QR code** (Android 11+)

```bash
sudo apt install adb qrencode avahi-daemon avahi-utils
python3 -m droidcheck pair
```

On the phone: Developer options > Wireless debugging > Pair device with QR code. Then run the
`collect` command it prints, and `scan`.

Kali has to be on the same Wi-Fi as the phone. In VirtualBox set the network to **Bridged
Adapter**. If the QR code doesn't work, use `pair --code`. Don't do this on public Wi-Fi.

**Bug report** (no connection needed)

Developer options > Take bug report, copy the zip to Kali, then:

```bash
python3 -m droidcheck scan bugreport.zip
```

Bug reports contain a lot of private data and don't include app certificates, so USB or Wi-Fi is
better.

Turn debugging off when you're done.

## Checks

`known-spyware` compares every app with the Echap stalkerware list: package name, signing
certificate and file hash. Renamed spyware usually keeps its certificate, so it still gets caught.

`risky-access` looks at where an app came from and what it can do:

| Installed from | Access | Severity |
| --- | --- | --- |
| Outside a store | Accessibility, or 3+ kinds of private data | HIGH |
| Outside a store | Device admin or notifications | MEDIUM |
| Outside a store | 1 or 2 kinds of private data | LOW |
| Store | Accessibility | MEDIUM |
| Store | Device admin, notifications, or 5+ kinds of private data | LOW |

Private data means SMS, call log, contacts, microphone, camera and location. Only granted
permissions count.

## Limits

- A finding is not proof. Password managers use accessibility and smartwatch apps read
  notifications.
- No findings doesn't mean the phone is clean. New spyware may not be on the list, and Pegasus-type
  spyware doesn't show up as an app at all.
- Preinstalled apps are only checked by name.
- Check the NOT CHECKED part of the report to see what was missing.

If you think someone is spying on you, don't delete the app yet. They may notice, and you lose the
evidence. Get help from another device first: <https://stopstalkerware.org>

## Development

```bash
python3 -m unittest            # tests
python3 tools/update_iocs.py   # update the stalkerware list
```

[docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) explains the code.

Don't commit scans of real phones. `.gitignore` covers the file names used above, not others.

## Credits

Stalkerware list by [Echap](https://github.com/AssoEchap/stalkerware-indicators), CC BY 4.0.
Idea from [MVT](https://github.com/mvt-project/mvt), no code from it is used.
