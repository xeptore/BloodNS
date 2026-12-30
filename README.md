# BloodNS

BloodNS is a lightweight IPv4 DNS manager for Windows, written in Blood. Switch DNS providers, save custom presets, and restore your previous settings from one window.

## Download

Download **BloodNS.exe** from the [latest release](https://github.com/xeptore/BloodNS/releases/latest). Save it in a local folder where BloodNS can replace the file when it updates. Run it and approve the Windows administrator prompt so it can change DNS settings.

BloodNS requires 64-bit Windows 10 (build 19041 or later) or Windows 11.

## Change DNS

1. Choose a network adapter. **Default interface** uses the adapter Windows selects for the default IPv4 route. If there’s no clear default, select one yourself. **All active adapters** includes active VPN and virtual adapters.
2. Choose a preset. BloodNS starts with Cloudflare, Google Public DNS, Quad9, and OpenDNS. To add your own, select **Add**, enter a name and a primary IPv4 address, and optionally add a secondary address. Select **Save**.
3. Check the addresses shown below the preset and select **Apply**. If you chose all active adapters, review the list and confirm.

You can edit or delete any preset, including the built-in ones.

## Restore settings and flush the cache

- **Restore previous** brings back the last saved IPv4 DNS settings for each selected adapter, even after you restart BloodNS.
- **Automatic (DHCP)** lets your network supply DNS servers again.
- **Flush DNS cache** clears the Windows DNS cache for the whole computer. BloodNS also does this automatically after a successful DNS change.

## Updates

BloodNS checks for updates in the background. It verifies signed downloads and installs them the next time you open the app. If an update fails, a warning appears in the main window and you can keep using the DNS controls.

[See what’s new in the changelog](CHANGELOG.md).
