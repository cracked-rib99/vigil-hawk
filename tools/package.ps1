# Builds share\Vigil Hawk.zip, a copy for any PC. Only the files named here go in, so nothing personal from dist\data can.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = "$root\dist\Vigil Hawk.exe"; $clam = "$env:ProgramFiles\ClamAV"; $share = "$root\share"; $out = "$share\Vigil Hawk"
if ((Get-AuthenticodeSignature $exe).SignerCertificate.Subject -notlike 'CN=NightHawk Software*') { throw 'Run tools\sign.ps1 first' }
if (-not (Test-Path "$clam\clamscan.exe")) { throw "ClamAV wasn't found in $clam" }
if (Test-Path $out) { Remove-Item -LiteralPath $out -Recurse -Force }
$null = New-Item -ItemType Directory -Force "$out\clamav", "$out\licences"
Copy-Item $exe $out
Copy-Item "$clam\*.dll", "$clam\clamscan.exe", "$clam\freshclam.exe", "$clam\COPYING.txt" "$out\clamav"
Copy-Item "$clam\certs", "$clam\COPYING" "$out\clamav" -Recurse
Copy-Item "$root\fonts\MGS1 Fonts LICENSE.txt" "$out\licences"
Copy-Item "$root\LICENSE" "$out\licences\Vigil Hawk LICENSE.txt"
$v = [regex]::Match((& "$clam\clamscan.exe" --version), 'ClamAV ([\d.]+)').Groups[1].Value
@"
VIGIL HAWK by NightHawk Software

For 64-bit Windows 10 and 11. Unzip the whole folder first, then run Vigil Hawk.exe.
Windows may say it protected your PC, because it doesn't know the publisher. Choose More info, then Run anyway.

1. Choose Update Signatures on the main menu. The first time downloads about 110 MB.
2. Optional: in System Configuration, select VirusTotal to get your own free key and paste it in.
3. Choose Quick Scan.

Keep Windows Security turned on. Vigil Hawk scans when you ask and doesn't block malware before it runs.
Your settings are kept in the data folder beside the program. They include your scan history, so leave that folder out if you pass this on.

LICENCE AND CREDITS
Vigil Hawk's own code is under the MIT licence, in the licences folder. Source code: https://github.com/cracked-rib99/vigil-hawk
ClamAV $v, in the clamav folder, is by Cisco Systems, Inc. It is free software under the GNU GPL version 2 and is included unmodified.
Its licences are in that folder. Source code: https://github.com/Cisco-Talos/clamav/releases/tag/clamav-$v
The pixel fonts MGS1 Codec and MGS1 HUD are by Andrew Gleeson (https://gleeson.itch.io/mgs1-fonts), unmodified, under CC BY-SA 4.0.
"@ | Set-Content "$out\Read me.txt" -Encoding utf8
$zip = "$share\Vigil Hawk.zip"
if (Test-Path $zip) { Remove-Item -LiteralPath $zip }
Compress-Archive -Path $out -DestinationPath $zip
"Packed ClamAV $v. $zip is $([math]::Round((Get-Item $zip).Length / 1MB)) MB"
