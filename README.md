# BloodNS

BloodNS is a compact IPv4 DNS manager for Windows 10 x64 (build 19041 or later) and Windows 11 x64. The interface uses Blood 0.0.27 and its native `ui` package. Windows requests administrator access when the app starts.

## Using BloodNS

- **Default interface** follows the active IPv4 default route with the lowest combined route and interface metric. If there is no unique choice, select an adapter. **All active adapters** includes connected virtual adapters and VPNs with an IPv4 address. It asks for confirmation.
- **Apply** sets the selected preset. **Automatic (DHCP)** clears static IPv4 DNS. **Restore previous** restores the last saved configuration for each target, including automatic DNS. A successful restore saves the displaced settings so you can switch back.
- Each DNS operation flushes the system-wide resolver cache after a successful change. **Flush DNS cache** runs it independently. If a multi-adapter change fails partway through, the status reports how many succeeded.
- Cloudflare, Google Public DNS, Quad9 and OpenDNS are seeded once. All presets can be edited or deleted. The list and per-adapter history live under `HKEY_CURRENT_USER\Software\BloodNS` for the account running the app.

## Test builds

Push a branch, open a pull request, or run **Windows x64** manually in GitHub Actions. Download the **BloodNS-windows-x64** artifact from the run and extract `BloodNS.exe`. Test builds have automatic updates disabled.

For a local build, install [Blood 0.0.27](https://github.com/anomalyco/blood/releases/tag/v0.0.27), Visual Studio C++ Build Tools with a Windows SDK, LLVM Clang and lld-link. In an x64 Visual Studio developer shell with PowerShell 7.4 or later, run

```powershell
./scripts/build.ps1
```

The script resolves the official UI dependency, runs checks and tests, builds `dist/BloodNS.exe`, and embeds and verifies the administrator manifest. The first build needs GitHub access. Commit the generated `package.lock` after the first successful dependency resolution.

## First stable release

1. Connect the project to a public GitHub repository. Create a GitHub Actions environment named `release`, restrict deployments to trusted version tags, and protect those tags.
2. Generate the ECDSA `brainpoolP512r1` signing key once from the repository root on macOS or Linux using Bash and Node.js 22 or later. Store the private file outside the repository and keep a secure backup.

   ```bash
   bash scripts/new-key.sh "$HOME/bloodns-signing-key"
   gh secret set BLOODNS_SIGNING_KEY --env release < "$HOME/bloodns-signing-key"
   ```

   Alternatively, paste the file contents into the `BLOODNS_SIGNING_KEY` environment secret in GitHub. Commit **only** `release-key.txt`, the public key. Existing installations trust this key, so replacing it requires distributing a new executable manually.

3. Push a stable tag such as `v0.1.0` on a trusted commit. The workflow builds, signs and publishes `BloodNS.exe`, `manifest.txt` and `manifest.sig` to GitHub Releases. The repository name comes from the workflow.
4. Download the executable from the release page. Keep it in a trusted local directory where the elevated app can replace it. BloodNS checks for the latest stable release and downloads updates in the background. The window stays usable during the check. If a check, download, or installation fails, a warning appears below the DNS status.
5. BloodNS verifies the manifest's ECDSA `brainpoolP512r1` signature with SHA-512 and checks the executable's SHA-512 digest. It saves verified newer releases in `BloodNS.exe.pending` and verifies them again on the next launch before installing silently. It keeps the old executable as `BloodNS.exe.previous`. The update signature is separate from Windows Authenticode signing.

## Windows verification

1. Record the initial IPv4 and IPv6 DNS settings with `Get-DnsClientServerAddress` in PowerShell. Launch the test executable and confirm the UAC prompt and the displayed adapter.
2. Apply a provider, then inspect `Get-DnsClientServerAddress -AddressFamily IPv4`. Close and reopen BloodNS, restore the previous settings and compare with the original. Repeat starting with static DNS, and check that IPv6 stayed intact.
3. Use **Automatic (DHCP)**, then **Restore previous**. Check that a manual flush reports success and that Windows clears cached records. Confirm that changing one adapter leaves the others alone.
4. Add a single-address preset, edit it, and delete a built-in. Delete all presets and restart. Confirm the list stays empty and Apply is unavailable.
5. With multiple connected adapters, check that **All active adapters** asks for confirmation. Try Cancel, then Confirm. Check each adapter and restore its previous settings.
6. With two successive stable releases available, launch the older executable. Use the DNS controls while it downloads the newer version. Once `BloodNS.exe.pending` appears, close and reopen BloodNS. Confirm that the newer version starts and the previous executable is retained.
7. Launch a stable build offline without a pending update. Confirm the window opens immediately and **Update check failed** appears without clearing DNS status. Interrupt a download or modify the pending file and check that BloodNS warns you and keeps the installed version.
