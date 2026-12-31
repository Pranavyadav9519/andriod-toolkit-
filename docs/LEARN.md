# Learn droidcheck

A guide for beginners. You do not need to know any commands to start.

## Start here

Open a terminal on Kali and type these two lines. Press Enter after each one.

```bash
cd ~/droidcheck
python3 -m droidcheck
```

The first line moves you into the droidcheck folder. The second starts a menu. Type `1` to scan
a pretend phone, and read the report. Then type `4` to see what the words mean.

The menu also shows the real command for every step, so you learn them as you use it.

## The four steps

Checking a real phone always goes in this order. Each step needs the one before it.

| Step | Command | What it does |
| --- | --- | --- |
| 1. Setup | `python3 -m droidcheck setup` | Shows which programs are missing |
| 2. Pair | `python3 -m droidcheck pair` | Connects your phone over Wi-Fi |
| 3. Collect | `python3 -m droidcheck collect my-phone` | Copies facts from the phone into a new folder named `my-phone` |
| 4. Scan | `python3 -m droidcheck scan my-phone` | Reads that folder and prints the report |

`my-phone` is only a folder name, and you can pick another. It does not exist until step 3 makes
it, so `scan my-phone` cannot work before `collect my-phone`.

With a USB cable, skip step 2.

Step 3 also seals the folder and prints a seal code. Write it on paper. The first time, it asks you
to choose a passphrase. To see later if anyone changed the folder, run
`python3 -m droidcheck verify my-phone`.

## All commands

| Command | Use it when |
| --- | --- |
| `python3 -m droidcheck` | You want the menu |
| `python3 -m droidcheck --help` | You forgot a command |
| `python3 -m droidcheck scan examples/demo-phone` | You want to practise |
| `python3 -m droidcheck pair --code` | The QR code does not show or does not work |
| `python3 -m droidcheck redteam` | You want to see attacks on the evidence get caught |
| `python3 -m droidcheck verify my-phone` | You want to know if evidence was changed |
| `python3 -m droidcheck scan bugreport.zip` | You saved a bug report on the phone |
| `python3 -m droidcheck scan my-phone --report report.txt` | You want to keep the report |

## How to read the report

```
[HIGH] App from outside a store with sensitive access
  App: com.example.syncservice
  - Accessibility is on: it can read the screen and press buttons.
  Next: Do you recognise this app, and did you turn this access on yourself?
```

- The word in brackets says how serious it is: CRITICAL, HIGH, MEDIUM or LOW.
- **App** is the app's technical name. Search the web for it if you do not know it.
- The lines with a dash are the reasons.
- **Next** is what to ask yourself.

A finding is a clue, not proof. No findings does not prove that a phone is clean.

## When something goes wrong

| What you see | What to do |
| --- | --- |
| `There is no folder or file named my-phone` | Run `collect my-phone` first |
| `No module named droidcheck` | You are in the wrong folder. Run `cd ~/droidcheck` |
| No QR code | Read the message. It lists what to fix. Or use `pair --code` |
| The QR code is cut off | Make the window bigger, or press Ctrl and minus |
| `Kali cannot see your Wi-Fi` | In VirtualBox: Settings, Network, Bridged Adapter. Restart Kali |
| `The phone did not answer` | Put the phone and Kali on the same Wi-Fi |
| No Developer options on the phone | Settings, About phone, tap Build number seven times |

## Practise

1. Scan the demo phone. Which app is the most serious, and why?
2. Open `examples/demo-phone/packages.txt` in a text editor. Find that app in it.
3. In the same file, find `com.example.notes`. Which permission was granted, and which refused?
4. Now read [HOW_IT_WORKS.md](HOW_IT_WORKS.md) to see how the program does what you just did.
