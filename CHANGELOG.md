# Changelog

## Unreleased

## v0.1.1

- Fixed dropdown alignment. The adapter menu opens below its selector without moving nearby controls, and both menus match their selectors’ widths.
- Updated to Blood 0.0.28, which adds smoother mouse-wheel scrolling in the interface.

## v0.1.0

First release for Windows 10 x64 (build 19041 or later) and Windows 11 x64. BloodNS requests administrator access at launch and manages IPv4 DNS.

- Switch DNS on the default network adapter, a specific adapter, or all active adapters.
- Start with Cloudflare, Google Public DNS, Quad9, and OpenDNS. Add, edit, or delete any preset.
- Restore each adapter’s previous DNS settings after a restart or switch back to automatic DNS (DHCP).
- Flush the Windows DNS cache manually or automatically after a DNS change.
- Download signed updates in the background. BloodNS verifies and installs them on the next launch. If an update fails, the main window shows a warning and the DNS controls stay available.
