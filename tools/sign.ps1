# Signs dist\Vigil Hawk.exe as NightHawk Software. Run it after every build.
# The certificate is self-made: it is created once in this account's personal store, and its private key can't be exported.
# Windows doesn't trust it on any PC, so this names the publisher and shows tampering, but doesn't remove "Unknown publisher".
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot '..\dist\Vigil Hawk.exe' | Resolve-Path
$name = 'CN=NightHawk Software, O=NightHawk Software'
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq $name -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | Sort-Object NotAfter | Select-Object -Last 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $name -FriendlyName 'NightHawk Software code signing' -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(10)
    "Created certificate $($cert.Thumbprint)"
}
$null = Set-AuthenticodeSignature -FilePath $exe -Certificate $cert -HashAlgorithm SHA256
$s = Get-AuthenticodeSignature $exe
if (-not $s.SignerCertificate -or $s.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or $s.Status -in 'HashMismatch', 'NotSigned') { throw "Signing failed: $($s.StatusMessage)" }
"Signed: $($s.SignerCertificate.Subject)"
"Windows says: $($s.Status) - $($s.StatusMessage)"
