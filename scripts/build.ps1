param(
    [string]$Version,
    [string]$Repository
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '..')

$header = '// Test build. Automatic updates disabled.'
if ($Version) {
    if ($Version -cnotmatch '^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$') {
        throw 'Use a stable major.minor.patch version.'
    }
    $parts = $Version.Split('.') | ForEach-Object { [uint16]$_ }
    if ($Repository -cnotmatch '^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$') {
        throw 'Supply the public owner/repository name.'
    }
    $publicKey = [Convert]::FromBase64String((Get-Content release-key.txt -Raw).Trim())
    if ($publicKey.Length -ne 64) { throw 'Expected the 64-byte P-256 public key.' }
    # BCRYPT_ECCPUBLIC_BLOB contains the ECDSA P-256 magic, coordinate size, X and Y.
    $blob = @(69, 67, 83, 49, 32, 0, 0, 0) + $publicKey
    $packed = ([long]$parts[0] -shl 32) -bor ([long]$parts[1] -shl 16) -bor $parts[2]
    $header = @"
#define BLOODNS_RELEASE 1
#define BLOODNS_REPO L"$Repository"
#define BLOODNS_VERSION $($packed)ULL
static BYTE release_key[] = { $($blob -join ', ') };
"@
    $package = Get-Content app/package.blood -Raw
    $package -replace 'version: "[^"]+"', "version: ""$Version""" | Set-Content app/package.blood
}
Set-Content app/windows/release.h $header -Encoding ascii
New-Item -ItemType Directory -Path dist -Force | Out-Null
blood pkg lock
blood check
blood test
blood lint
blood build bloodns.main --release -o dist/BloodNS.exe

# Keep Blood's DPI, UTF-8 and long-path settings when adding the UAC requirement.
$exe = (Resolve-Path dist/BloodNS.exe).Path
$manifest = Join-Path (Split-Path $exe) 'app.manifest'
mt.exe -nologo "-inputresource:$exe;#1" "-out:$manifest"
[xml]$xml = Get-Content $manifest -Raw
$level = $xml.SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
if (!$level) {
    $ns = 'urn:schemas-microsoft-com:asm.v3'
    $node = $xml.DocumentElement
    foreach ($tag in 'trustInfo', 'security', 'requestedPrivileges', 'requestedExecutionLevel') {
        $child = $node.SelectSingleNode("*[local-name()='$tag']")
        if (!$child) { $child = $node.AppendChild($xml.CreateElement($tag, $ns)) }
        $node = $child
    }
    $level = $node
}
$level.SetAttribute('level', 'requireAdministrator')
$level.SetAttribute('uiAccess', 'false')
$xml.Save($manifest)
mt.exe -nologo -manifest $manifest "-outputresource:$exe;#1"
mt.exe -nologo "-inputresource:$exe;#1" "-out:$manifest"
[xml]$check = Get-Content $manifest -Raw
if ($check.SelectSingleNode("//*[local-name()='requestedExecutionLevel']").level -ne 'requireAdministrator') {
    throw 'The executable requires an administrator manifest.'
}
