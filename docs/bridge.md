# The bridge on your computer

The SafeCAC bridge does the post-quantum TLS sign-in for your browser, signed by the card in your reader. The installers run it in the background as `safecac-bridge`: from the end of the install, and again each time anyone signs in to the computer. There is no window to keep open. try.safecac.com finds the bridge on its own, and a card you insert shows up on its pages.

## What starts it

| | Started by | Restarted if it fails |
|---|---|---|
| Windows | The Run key: `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, value "SafeCAC Bridge". It has no window. | No; it starts again at the next sign-in, or from SafeCAC Bridge in the Start menu |
| macOS | The LaunchAgent `/Library/LaunchAgents/com.safecac.bridge.plist`. System Settings shows it among the login items, under Allow in the Background. | Yes, by launchd |
| Debian, Ubuntu | The desktop's autostart entry, `/etc/xdg/autostart/safecac-bridge.desktop`, when you sign in to the desktop | No |

One bridge runs per user. If it cannot reach the hosted service, for instance before the network is up, it tries again after 1 second, then 2, 4 and so on, up to once a minute. Its link to the service reconnects by itself.

## Commands

`pqbridge`, installed beside it, controls the bridge in the background:

| Command | What it does |
|---|---|
| `pqbridge start` | Starts it, if it is not running |
| `pqbridge stop` | Stops it until you start it again or next sign in |
| `pqbridge logs` | Says whether its log is on, and where the log is |
| `pqbridge logs on` / `off` | Turns the log on or off. A running bridge switches within two seconds |
| `pqbridge logs follow` | Turns the log on and shows new lines as they are written, until Ctrl+C |
| `pqbridge service URL` | Connects it to another hosted service; `pqbridge service default` goes back to https://try.safecac.com |

On Windows, SafeCAC Bridge in the Start menu starts the bridge, and SafeCAC Bridge log opens a window that follows its log.

## Logs

The log is off until you turn it on. It then records:

- when the bridge starts and stops, and its version
- each try to reach the hosted service, and why one failed
- the address it listens on, and another bridge or program holding it
- each card the link reports, and a card that did not answer
- each request it answers: the path, status and time. Never the query, which carries the sign-in request, and never the PIN
- each sign-in: the holder, the key, the reader, and the identity provider's answer or why it failed

| | Log | Settings, hosted PKI |
|---|---|---|
| Windows | `%LOCALAPPDATA%\SafeCAC\logs\bridge.log` | `%LOCALAPPDATA%\SafeCAC` |
| macOS | `~/Library/Logs/SafeCAC/bridge.log` (Console.app shows it too) | `~/.safecac` |
| Linux | `~/.safecac/logs/bridge.log` | `~/.safecac` |

At 8 MB the log starts again, and the full one before it is kept as `bridge.log.1`. The settings are in `bridge.json`: `{"logs": true}` and, for another service, `"service": "https://..."`. Where no service is set, the `SAFECAC_URL` environment variable picks one.

## Your own bridge in a terminal

To see everything at once, or to sign in with the simulator, run a bridge yourself:

```bash
pqbridge stop
pqbridge --hosted https://try.safecac.com --reader auto
```

It prints its log in the terminal and keeps the bridge's address until you stop it with Ctrl+C. You can also leave the background bridge running: it waits while another bridge holds the address, and takes over when that one stops. `pqbridge start` starts it again at once.

## Removing it

- **Windows:** uninstall SafeCAC in Settings, Apps. The uninstaller stops the bridge and removes the Run key.
- **macOS:** stop it and remove what the package installed:

  ```bash
  launchctl bootout gui/$(id -u)/com.safecac.bridge
  sudo rm /Library/LaunchAgents/com.safecac.bridge.plist
  sudo rm /usr/local/bin/pqbridge /usr/local/bin/pqpki /usr/local/bin/safecac-bridge
  sudo rm -r /usr/local/lib/safecac /usr/local/share/doc/safecac
  sudo pkgutil --forget com.safecac.tools
  ```

- **Debian, Ubuntu:** `sudo apt remove safecac`. A bridge already running stops when you sign out, or with `pqbridge stop` before removing.

The settings, hosted PKI and log stay in the folders above until you delete them.
