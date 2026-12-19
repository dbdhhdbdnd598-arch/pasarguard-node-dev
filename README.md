# PasarGuard node (dev build)

The [PasarGuard](https://github.com/PasarGuard) node from the `dev` branch: Xray, WireGuard and the Telegram proxy
(MTProto). Built from the official source; every push to `dev` publishes a multi-arch image and plain archives.

## Install without Docker

For a small VPS or an LXC container that cannot run Docker:

```
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/install-node.sh)"
```

It installs the node as a systemd service, starts it, and prints a `pasarguard://` connection string.
In the panel, open **Nodes › Add node**, paste the string, choose a name and a core, and the node is added.

To show the string again later: `pg-node connection-string`.

The download is checked against the checksum published next to it. The string carries the node's API key: keep it
private.

## Install with Docker

The image is `ghcr.io/dbdhhdbdnd598-arch/pasarguard-node-dev:dev`. The package is private: sign in to GHCR with a
token that can read it (`read:packages`) before pulling.

```
echo "$TOKEN" | docker login ghcr.io -u <github user> --password-stdin
docker pull ghcr.io/dbdhhdbdnd598-arch/pasarguard-node-dev:dev
```

## Install the panel

```
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/install-panel.sh)"
```

This runs the official PasarGuard panel installer unchanged (same questions, SSL and database setup) and starts the
panel on `ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev`: the `dev` branch with per-admin **My Hosts**,
**Subscription pages** and the Telegram proxy. No sign-in and no token: the panel image comes from this
repository's public release and is loaded into Docker directly.

The panel switches to this image by itself about a minute after it comes up, while the installer is still showing
the logs. Press Ctrl-C when you are done reading them. `pasarguard` stays usable as before (`status`, `logs`,
`backup`, `update`, …) and keeps the panel on this image.

To publish a newer panel image: `docker save <image> | gzip > pasarguard-panel-linux-amd64.tar.gz`, add its
`.sha256` (`sha256sum <file> > <file>.sha256`), and upload both to the `node-dev` release.

## Files

| File | Purpose |
| --- | --- |
| `install-node.sh` | the installer above, as a single file |
| `install-panel.sh` | installs the panel on this image, as a single file |
| `pasarguard-command.sh` | the `pasarguard` command it installs; downloaded by `install-panel.sh` |
| `test-installer.sh` | runs the node installer in a sandbox and checks what it leaves behind |
| `test-install-panel.sh` | runs the panel installer and its `pasarguard` command in a sandbox |

The tests stub every system command and use inert binaries: nothing is installed and nothing proxy-like runs.

```
./test-installer.sh                                    # node installer only
./test-installer.sh ./install-node.sh ../panel         # also read the string back with the panel's decoder
./test-install-panel.sh
```
