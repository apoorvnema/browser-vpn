# Browser VPN

A Chrome extension that sends **only one browser profile's traffic** through a
WireGuard or OpenVPN tunnel. Windows, your other apps and your other Chrome
profiles keep their normal connection. No admin rights are needed, and no
network adapter or route is added to Windows.

## How it works

```
Chrome profile ──SOCKS5──▶ 127.0.0.1:<port> ──▶ tunnel ──▶ VPN server ──▶ internet
(this extension sets the proxy for this profile only)
```

The extension starts a small helper program (`browser-vpn-host.exe`) through
Chrome native messaging, and points this profile's proxy setting at the
helper's local SOCKS5 port.

- **WireGuard** runs entirely inside the helper: `wireguard-go` with a
  user-space network stack (gVisor netstack). Windows never sees a VPN adapter.
- **OpenVPN** runs the real `openvpn` in a small Docker container. Its tun
  adapter, routes and firewall exist only inside the container, which
  publishes a SOCKS5 proxy on `127.0.0.1`. This works with any `.ovpn`,
  including `tls-auth` and `tls-crypt`. The helper builds the image the
  first time (about a minute) and starts Docker Desktop if it isn't running.

DNS lookups also go through the tunnel: the proxy resolves host names on the
VPN side, using the VPN's DNS servers when it provides them.

## Setup

Download from the repository's **Releases** page (every push also builds the
same files under the **Actions** tab):

| File | What it is |
|---|---|
| `BrowserVPN-Helper-Setup-<version>.exe` | The helper. Double-click to install it. |
| `browser-vpn-extension-<version>.zip` | The Chrome extension. |
| `browser-vpn-<version>.zip` | Both, plus `install.cmd` and `uninstall.cmd`. |

1. Run **`BrowserVPN-Helper-Setup-<version>.exe`** (or `install.cmd` from the
   full zip). It installs the helper for your Windows user, without admin
   rights, and registers it for Chrome, Chromium, Edge and Brave (Opera and
   Vivaldi read Chrome's entry). The helper isn't code-signed, so Windows
   SmartScreen may warn about it: click **More info**, then **Run anyway**.
2. Extract the extension zip, open `chrome://extensions`, turn on
   **Developer mode**, click **Load unpacked**, and choose the extracted
   folder (the one containing `manifest.json`).
3. Click the extension icon, then **+ Import config**, and pick a WireGuard
   `.conf` or OpenVPN `.ovpn` file. Click **Connect**.

OpenVPN profiles need Docker Desktop installed. WireGuard profiles don't.

To use different VPNs at once, use separate Chrome profiles. Each profile has
its own copy of the extension and its own tunnel.

## Safety behaviour

- **Kill switch.** If the tunnel or helper stops while connected, the proxy
  stays pointed at the dead port, so pages fail to load instead of quietly
  using your normal connection. Click **Reconnect** or **Disconnect**.
  Inside the OpenVPN container, a firewall rule only lets the proxy send
  traffic through the tunnel.
- **Browser restart.** If you were connected, it reconnects automatically,
  and pages stay blocked until it does.
- **WebRTC** is limited to the proxy while connected, so sites can't learn
  your real IP through it.

## Limits

- Only TCP goes through the tunnel (a SOCKS5 limit in Chrome). Chrome
  automatically uses TCP instead of QUIC, so websites work normally.
- Configs, including private keys and any OpenVPN password, are kept in the
  extension's local storage in your Chrome profile, unencrypted, like other
  VPN apps store their profiles.
- The local proxy has no password, so other programs on this PC could use it
  while you're connected. It only listens on `127.0.0.1`.
- Incognito windows from this profile use the same proxy.
- The helper is Windows-only for now.

## Building

Needs Go (version in `host/go.mod`).

```powershell
.\build.ps1          # builds dist\browser-vpn-host.exe
cd host; go test .   # WireGuard end-to-end test and config parsing tests
```

The helper's log is at `%LOCALAPPDATA%\BrowserVPN\host.log`. It never logs
configs, keys or passwords.

## Uninstall

Remove the extension from `chrome://extensions`, then run **`uninstall.cmd`**.
It removes the registry entries, the helper folder, and the Docker image and
containers.

## License

[MIT](LICENSE)
