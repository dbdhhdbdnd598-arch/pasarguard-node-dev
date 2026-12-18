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

## Files

| File | Purpose |
| --- | --- |
| `install-node.sh` | the installer above, as a single file |
| `test-installer.sh` | runs the installer in a sandbox and checks what it leaves behind; nothing proxy-like is executed |

```
./test-installer.sh                                    # installer only
./test-installer.sh ./install-node.sh ../panel         # also read the string back with the panel's decoder
```
