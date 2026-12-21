# PasarGuard node and installers (dev build)

The [PasarGuard](https://github.com/PasarGuard) node from the `openvpn` branch (Xray, WireGuard, the Telegram
proxy/MTProto and OpenVPN), plus the install scripts for the node and for the [panel](https://github.com/dbdhhdbdnd598-arch/pasarguard-panel-dev).
Everything here is public: the code, the Docker images and the downloads. No account, token or sign-in is needed.

## Install

**Node**: works on any fresh Ubuntu/Debian server, with or without Docker.

```
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/openvpn/install-node.sh)"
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
panel on `ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:main`: the panel's `main` branch, with per-admin
**My Hosts**, **Subscription pages** and the Telegram proxy. (`PANEL_IMAGE=…:dev bash install-panel.sh`
installs the development branch instead.)

The panel switches to this image by itself about a minute after it comes up, while the installer is still showing
the logs. Press Ctrl-C when you are done reading them. The `pasarguard` command keeps working as before (`status`,
`logs`, `backup`, `update`, …) and keeps the panel on this image.

Do not use the stock installer for this panel: it installs the image without My Hosts and Subscription pages.

## Docker images

Both are public and multi-arch (amd64, arm64), rebuilt on every push to the branch named by the tag (`main`,
`dev`) or, for OpenVPN, to the node's own branch. The OpenVPN build has its own tag:

```
docker pull ghcr.io/dbdhhdbdnd598-arch/pasarguard-node-dev:openvpn
docker pull ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:main
docker pull ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev   # development branch
```

An OpenVPN node needs `NET_ADMIN` and the host's `/dev/net/tun` to create its tunnel interfaces, so it does not
work inside a container that forbids them. `docker-compose.yml` grants both (`cap_add` and `devices`); a host that
cannot provide the tun device, such as some restricted VPS or containers, cannot run OpenVPN.

## Notes

- The connection string carries the node's API key: keep it private.
- The node installer refuses to run when a node is already running on the server.
- On a server that cannot run Docker (some LXC containers), use the node installer: it installs the node as a
  systemd service instead. The service runs with exactly the capabilities its backends need (`NET_ADMIN`, and
  `/dev/net/tun` for OpenVPN); the host must allow both, which most LXC containers do but some forbid.
- The panel installer needs Docker. On a server without it, the official installer installs Docker first.

## Updating a node installed without Docker

An earlier version of the installer wrote a systemd unit without the capability grant, so WireGuard did not
work on that node and OpenVPN could not. The installer refuses to run while the service is active, so to give an
existing node the new unit:

```
sudo systemctl stop pg-node
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/openvpn/install-node.sh)"
```

The installer starts the service itself when it is done and keeps the node's API key and certificate, so the
panel keeps seeing the same node. `pg-node connection-string` prints the same line as before.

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
