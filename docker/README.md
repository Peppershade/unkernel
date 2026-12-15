# unkernel on a server, with an encrypted disk

This runs unkernel (Alpine or Debian on Linux compiled to WebAssembly) in a
Docker container. Everything the guest keeps goes to a persistent data disk
that is **encrypted at rest**, and you unlock it with a passphrase each time
the machine boots, as with LUKS on a laptop.

- **Cipher:** AES-256-XTS per 512-byte sector, as dm-crypt uses.
- **Key:** a random 512-bit master key is stored in the image's header. It is
  wrapped with AES-256-GCM under a key derived from your passphrase with scrypt
  (N=2^17, r=8, p=1; about 0.3 s and 128 MiB per attempt).
- **What leaks:** the image file is sparse. It shows which sectors were ever
  written, but not their contents.
- **What it does not do:** like LUKS, XTS keeps the data confidential but does
  not detect tampering.
- **What's protected:** the disk image on the server's storage, its backups and
  snapshots. A running machine holds the key in memory, as any unlocked disk
  does.

## Requirements

- Linux on x86-64 or arm64, with Docker Engine and the Compose plugin
  (`docker compose version`)
- 1-2 GiB of RAM for the default 1024 MiB guest, plus disk space for the data
  disk (sparse: it uses only what the guest writes)
- Outbound HTTPS while building (npm, GitHub releases). At run time the
  guest's network uses the server's own connection.

## Set it up

```sh
git clone -b encrypted-boot https://github.com/Peppershade/unkernel.git
cd unkernel
docker compose -f docker/compose.yaml up -d --build
docker attach unkernel
```

On the first start the container asks for a new passphrase twice, creates
the encrypted disk (`UNKERNEL_DATA_SIZE`, 20 GiB by default) in the
`unkernel-data` volume, and boots. **The passphrase cannot be recovered:**
without it the data is gone.

When you attach, you are on the guest's console:

- Type the passphrase when asked. It is not echoed.
- **Ctrl-P Ctrl-Q** detaches and leaves the guest running.
- **Ctrl-]** or `sudo poweroff` stops the guest. With `restart: unless-stopped`
  it boots again and waits for the passphrase.
- **Ctrl-C** goes to the guest, so it does not stop the container.

After a reboot of the server, or `docker compose restart`, the container
waits at the passphrase prompt until you `docker attach unkernel` and type it.
`docker logs unkernel` shows whether it is waiting.

`docker compose -f docker/compose.yaml stop` powers the guest off cleanly
(SIGTERM runs `poweroff` in the guest; ext4 is left clean).

## Settings

Edit `environment:` in `docker/compose.yaml`:

| Variable | Default | Does |
| --- | --- | --- |
| `UNKERNEL_DISTRO` | `alpine` | `alpine` or `debian` (build with `UNKERNEL_DISTROS: alpine,debian` to bake Debian in) |
| `UNKERNEL_MEM` | `1024` | guest memory in MiB |
| `UNKERNEL_CPUS` | 1 | guest CPUs |
| `UNKERNEL_DATA_SIZE` | `20G` | size of a new disk (a disk that exists keeps its size; see `crypt grow`) |
| `UNKERNEL_FORWARDS` | none | guest ports to publish, `"HOSTPORT:GUESTPORT ..."` |
| `UNKERNEL_ARGS` | none | more `unkernel` CLI options (`unkernel --help`) |

To reach a service in the guest, forward it and publish the port. For SSH
in the guest, on port 2222 of the server's loopback:

```yaml
    environment:
      UNKERNEL_FORWARDS: "2222:22"
    ports:
      - "127.0.0.1:2222:2222"
```

Then in the guest (Alpine): `sudo apk add openssh && sudo ssh-keygen -A &&
sudo /usr/sbin/sshd`, and set a password or key for `user`.

## Unlocking without a person (optional)

To boot without typing, give the container the passphrase as a Docker
secret. Uncomment the `secrets:` blocks in `docker/compose.yaml` and put the
passphrase in `docker/passphrase.txt` (`chmod 600`; git ignores it). This
trades away most of the protection: anyone with the server's disk has both the
image and its passphrase. It still protects copies of the volume and backups
that leave without that file.

## Managing the disk

The image's entrypoint runs `unkernel crypt ...` when it is given `crypt`.
Stop the machine first (`docker compose -f docker/compose.yaml stop`):

```sh
# change the passphrase (the data is not rewritten)
docker compose -f docker/compose.yaml run --rm unkernel crypt passwd /data/disk.img
# grow the disk; the guest grows its file system at the next boot
docker compose -f docker/compose.yaml run --rm unkernel crypt grow /data/disk.img 50G
# the header: size and key derivation parameters
docker compose -f docker/compose.yaml run --rm unkernel crypt info /data/disk.img
```

To bring an existing plain data disk (`--data FILE` from `npx unkernel`) over,
copy it into the volume and run
`crypt encrypt /data/plain.img /data/disk.img`. Check that it boots, then
delete the plain copy.

Back up the volume while the machine is stopped. The file is ciphertext,
so the backup is encrypted too.

```sh
docker run --rm -v unkernel_unkernel-data:/data -v "$PWD":/backup busybox \
  tar -cSf /backup/unkernel-disk.tar -C /data disk.img
```

## Updating

The SDK and CLI are built from this checkout. The kernel comes from the npm
release named by `UNKERNEL_RELEASE` in the `Dockerfile`, which must match
the upstream commit the checkout is based on. To move to a newer upstream
release:

1. Rebase this branch onto its tag.
2. Set `UNKERNEL_RELEASE` to that version.
3. Run `docker compose -f docker/compose.yaml up -d --build`.

The disk format does not depend on the release.

If Docker Hub limits your pulls, build with
`--build-arg NODE_IMAGE=public.ecr.aws/docker/library/node:24-bookworm-slim`.
