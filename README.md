# PasarGuard node and installers (dev build)

The [PasarGuard](https://github.com/PasarGuard) node from the `dev` branch (Xray, WireGuard and the Telegram
proxy/MTProto), plus the install scripts for the node and for the [panel](https://github.com/dbdhhdbdnd598-arch/pasarguard-panel-dev).
Everything here is public: the code, the Docker images and the downloads. No account, token or sign-in is needed.

## Install

**Node**: works on any fresh Ubuntu/Debian server, with or without Docker.

```
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/install-node.sh)"
```

It prints one line starting with `pasarguard://`. In the panel open **Nodes › Create Node**, paste it, choose a
name and a core, and click **Add node**. To show the line again later: `pg-node connection-string`.

**Panel**: asks for SSL and the database, like the official installer.

```
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/install-panel.sh)"
```

A database can be chosen directly, for example `... install-panel.sh)" install --database mysql`.

## What the panel installer does

It runs the official PasarGuard installer unchanged (pinned to one commit, checked by its SHA-256), then starts the
panel on `ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev`: the `dev` branch with per-admin **My Hosts**,
**Subscription pages** and the Telegram proxy.

The panel switches to this image by itself about a minute after it comes up, while the installer is still showing
the logs. Press Ctrl-C when you are done reading them. The `pasarguard` command keeps working as before (`status`,
`logs`, `backup`, `update`, …) and keeps the panel on this image.

Do not use the stock installer for this panel: it installs the image without My Hosts and Subscription pages.

## Docker images

Both are public and multi-arch (amd64, arm64), rebuilt on every push:

```
docker pull ghcr.io/dbdhhdbdnd598-arch/pasarguard-node-dev:dev
docker pull ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev
```

## Notes

- The connection string carries the node's API key: keep it private.
- The node installer refuses to run when a node is already running on the server.
- On a server that cannot run Docker (some LXC containers), use the node installer: it installs the node as a
  systemd service instead.
- The panel installer needs Docker. On a server without it, the official installer installs Docker first.

## Files

| File | Purpose |
| --- | --- |
| `install-node.sh` | node installer, a single file |
| `install-panel.sh` | panel installer, a single file |
| `pasarguard-command.sh` | the `pasarguard` command the panel installer installs |
| `test-installer.sh` | runs the node installer in a sandbox and checks what it leaves behind |
| `test-install-panel.sh` | runs the panel installer and its `pasarguard` command in a sandbox |

The tests stub every system command and use inert binaries: nothing is installed and nothing proxy-like runs.

```
./test-installer.sh                                    # node installer only
./test-installer.sh ./install-node.sh ../panel         # also read the string back with the panel's decoder
./test-install-panel.sh
```
