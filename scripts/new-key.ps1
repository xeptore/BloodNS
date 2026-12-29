param([Parameter(Mandatory)][string]$PrivateKeyPath)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PrivateKeyPath)
if ($path.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose a private key location outside the repository.'
}
$publicPath = Join-Path $root 'release-key.txt'
if ((Test-Path $path) -or (Test-Path $publicPath)) { throw 'A key already exists.' }

$key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
try {
    $point = $key.ExportParameters($false).Q
    $secret = [Convert]::ToBase64String($key.ExportPkcs8PrivateKey())
    $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        if (!$IsWindows) {
            [IO.File]::SetUnixFileMode($path, [IO.UnixFileMode]'UserRead, UserWrite')
        }
        $file.Write([Text.Encoding]::ASCII.GetBytes($secret))
    } finally { $file.Dispose() }
    [IO.File]::WriteAllText($publicPath, [Convert]::ToBase64String($point.X + $point.Y))
} finally { $key.Dispose() }
