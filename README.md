# Vigil Hawk

A second-opinion malware scanner for Windows with a PS2-inspired interface. Written in C++ with only Windows' own libraries. Keep Windows Security turned on: Vigil Hawk scans when you ask, and does not block malware before it runs.

## Use
Run `dist\Vigil Hawk.exe`. You can also drop files on the window, or pass paths on the command line.

| Action | Keyboard | Xbox pad |
|---|---|---|
| Move | Arrows | D-pad / stick |
| Cross: select | Enter | A |
| Circle: back | Esc | B |
| Triangle | T | Y |
| Square | S | X |
| Full screen | F11 | |

## Databases
- **ClamAV**: the shared package carries it in its `clamav` folder. Otherwise install it from clamav.net, and Vigil Hawk finds it in Program Files. Then choose Update Signatures on the main menu. Vigil Hawk keeps its own copy of the signatures in `dist\data\signatures`, so updating needs no administrator rights. It never updates by itself; the main menu says so when the signatures are more than a week old.
- **VirusTotal** and **MalwareBazaar**: get free keys, copy them, and choose Paste key from clipboard in System Configuration. They are stored encrypted in `data\vigil.ini`; a key typed into that file is encrypted the next time Vigil Hawk reads it. Only your Windows account on this PC can decrypt it, though any program you run yourself still could. On another PC, paste the key again.
- A file counts as a known threat when at least 10 VirusTotal engines flag it (`VT_THREAT_ENGINES` in `src/threatdb.h`). With 1 to 9 it is only suspicious.
- **Your own list**: put SHA-256 hashes in `dist\data\hashes.txt`, one per line.

Only SHA-256 fingerprints of programs that aren't signed by a well-known publisher are sent online, never files. Answers are remembered for a week.

## Using it on other PCs
`tools\package.ps1` builds `share\Vigil Hawk.zip`: the program, ClamAV and the licences, without your key, history or lists. Unzip it on any 64-bit PC with Windows 10 or 11, run `Vigil Hawk.exe` and choose Update Signatures. Settings are kept in `data` beside the program, or in `%LOCALAPPDATA%\Vigil Hawk` when that folder is read-only. Don't share the `dist` folder itself, because it holds your data.

## Trusting files
On the results screen, Triangle opens Options, where you can trust one file or all suspicious ones. Trusted files are left out of later scans until their contents change. A file trusted while it was only suspicious is also shown again if it becomes a known threat. To undo it, use System Configuration > Trusted Files. The list is kept in `dist\data\trusted.tsv`.

## What gets checked
Programs, scripts, archives and installers up to 1 GB are fingerprinted. Media and other data files only get a header check for disguised programs, plus ClamAV when installed. Programs signed by well-known publishers (Microsoft, Google, Valve and so on) are not looked up online. Other signed programs are, because adware is often signed too. Running and startup programs are looked up first. Cloud-only files are skipped so they aren't downloaded.

Each tower on the main menu is a past scan: taller means more files, red means something was found.

ClamAV spends at most 15 seconds on each file and skips files over about 100 MB; the results say how many were only partly checked. Files it has checked are remembered until the signatures change, so the first scan is the slow one.

## Graphics
The 3D scenes use 8x MSAA and ray-traced reflections, shadows and lights. The rays are traced in an ordinary Direct3D 11 shader, so no RT hardware is needed. System Configuration can turn ray tracing off.

## Credits
Headings, the main menu and button hints use [MGS1 Codec and MGS1 HUD](https://gleeson.itch.io/mgs1-fonts) by Andrew Gleeson, unmodified, under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The fonts are built into the program; keep this credit if you share it. Their licence is in `fonts`.

## Build
    cmake -S . -B build -G "Visual Studio 17 2022" -A x64
    cmake --build build --config Release --parallel
    powershell -ExecutionPolicy Bypass -File tools\sign.ps1
    build\Release\VigilTests.exe          (add --net to also check the online services answer)

`tools\sign.ps1` signs the program as NightHawk Software with a self-made certificate, created on first use in your Windows certificate store. Run it after every build, because building removes the signature. Windows does not trust the certificate, so it still shows the publisher as unknown.

## Licence
Vigil Hawk's own code is under the [MIT licence](LICENSE). That does not cover the fonts in `fonts` (CC BY-SA 4.0) or the ClamAV files in the release zip (GNU GPL version 2, with its own licence files).
