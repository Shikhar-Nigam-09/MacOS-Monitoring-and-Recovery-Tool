# Sentinel Operations Guide (macOS)

## Locations

| Artifact | Path |
|---|---|
| LaunchAgent plist | `~/Library/LaunchAgents/com.sentinel.daemon.plist` |
| Data directory (`0700`) | `~/Library/Application Support/Sentinel/` |
| SQLite database (`0600`) | `~/Library/Application Support/Sentinel/sentinel.db` |
| Ring buffer snapshot | `~/Library/Application Support/Sentinel/buffer.snapshot.json.gz` |
| Incident bundles | `~/Library/Application Support/Sentinel/incidents/` |
| Logs directory (`0700`) | `~/Library/Logs/Sentinel/` (`sentinel.log`, `launchd.stdout.log`, `launchd.stderr.log`) |

## Install & Uninstall

```bash
# Preview the generated LaunchAgent plist without modifying launchd
sentinel service install --dry-run

# Install and start the LaunchAgent (runs on login, restarts on crash)
sentinel service install

# Check LaunchAgent registration and daemon health
sentinel service status
sentinel status
sentinel status --history --hours 24

# Tail logs
sentinel service logs --tail 50

# Roll back / uninstall (stops the service and removes the plist; preserves all data and logs)
sentinel service uninstall
```

## Starting, Stopping, and Restarting

When the LaunchAgent is installed:
- `sentinel stop` runs `launchctl bootout gui/$(id -u)/com.sentinel.daemon` so `launchd` does **not** immediately respawn the daemon.
- `sentinel start` runs `launchctl bootstrap` and `launchctl kickstart -k`.
- `sentinel restart` runs `launchctl kickstart -k`.

To stop everything completely:
```bash
sentinel stop
# Or to also remove the LaunchAgent registration:
sentinel service uninstall
```

## Moving the Repository or Virtualenv

The LaunchAgent plist stores absolute paths to the virtualenv Python interpreter, `config/sentinel.yaml`, and `WorkingDirectory`. If you move or recreate the repo or `.venv`, re-run:

```bash
sentinel service install
```

## macOS Permissions Note (Full Disk Access)

When launched by `launchd`, macOS TCC restricts access to protected locations such as `~/.Trash` and parts of `~/Library/Containers`. The `disk_low` space consumer scan will gracefully report `"no permission"` for those paths and continue without failing.

Granting Full Disk Access to the `.venv` Python binary in **System Settings -> Privacy & Security -> Full Disk Access** is optional and not required for Sentinel to operate.

## Menu Bar App LaunchAgent (`com.sentinel.menubar`)

The macOS menu bar app runs as a separate Dock-hidden process (`NSApplicationActivationPolicyAccessory`) and polls the local daemon API on `127.0.0.1:8765`.

- **Plist:** `~/Library/LaunchAgents/com.sentinel.menubar.plist`
- **Logs:** `~/Library/Logs/Sentinel/menubar.stdout.log` and `menubar.stderr.log`
- **Policy:** `RunAtLoad = true`, `KeepAlive = {SuccessfulExit: false}` (restarts only on crash), `ThrottleInterval = 30`

```bash
# Install and start the menu bar app at login
sentinel gui install

# Check menu bar LaunchAgent status
sentinel gui status

# Uninstall menu bar LaunchAgent
sentinel gui uninstall

# Open the native dashboard window directly
sentinel dashboard [--page overview|incidents|services|runbooks|health] [--incident <id>]
```
