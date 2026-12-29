param([Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
if ($Version -cnotmatch '^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$') {
    throw 'Invalid release version.'
}
$exe = Get-Item dist/BloodNS.exe
if ($exe.Length -gt 64MB -or !$exe.Length) { throw 'Invalid executable size.' }
$hash = (Get-FileHash $exe.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [Text.Encoding]::ASCII.GetBytes($Version + [char]10 + $hash + [char]10)
$key = [Security.Cryptography.ECDsa]::Create()
try {
    $key.ImportPkcs8PrivateKey([Convert]::FromBase64String($env:BLOODNS_SIGNING_KEY), [ref]$null)
    $point = $key.ExportParameters($false).Q
    if ([Convert]::ToBase64String($point.X + $point.Y) -cne (Get-Content release-key.txt -Raw).Trim()) {
        throw 'Signing key does not match release-key.txt.'
    }
    $signature = $key.SignData($manifest, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)
    if ($signature.Length -ne 64) { throw 'Expected a P-256 signature.' }
    [IO.File]::WriteAllBytes((Join-Path $exe.DirectoryName 'manifest.txt'), $manifest)
    [IO.File]::WriteAllBytes((Join-Path $exe.DirectoryName 'manifest.sig'), $signature)
} finally { $key.Dispose() }
