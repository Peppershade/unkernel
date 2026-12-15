# unkernel on your own server

This runs the unkernel website, the same desktop as unkernel.dev, from your
own server. Each visitor's Linux runs in their own browser, as on the real
site. The server only sends the page, the kernel and the distro images
(Alpine and Debian), and relays the guests' network.

## The data disk: fresh, saved or encrypted

The data disk is `/data` in the guest. It also holds your changes to the
root file system: installed packages, your home directory, settings. It lives
in the visitor's browser, never on the server. Each visitor picks one of three
modes in **Settings → Storage**:

| Mode | Setting | URL | What you get |
| --- | --- | --- | --- |
| Fresh | *Data disk* off | `?data=0` | A clean system at every boot; nothing is saved. |
| Saved (default) | *Data disk* on | `?crypt=0` | Created in the browser on the first visit (OPFS, or IndexedDB where OPFS is missing), kept across visits. As on unkernel.dev, Export and Import move it as a `.kwsparse.gz` file. |
| Encrypted | *Encrypt the data disk* on | `?crypt=1` | A separate disk, encrypted in the browser. Its passphrase is asked before every boot. |

**About the encrypted disk:**
- **Cipher:** every 512-byte sector is encrypted with AES-256-XTS (as LUKS and
  dm-crypt do) before the browser stores it.
- **Key:** a random 512-bit master key, wrapped with AES-256-GCM under a key
  derived from the passphrase (PBKDF2-SHA256, 600,000 iterations).
- **What stays in the browser:** the passphrase and the key never leave it,
  and the server never sees the disk at all.
- **First boot:** the page asks for a new passphrase twice and creates the
  disk from the empty file system.
- **Later boots:** it asks to unlock. A wrong passphrase is asked again, and
  *Boot without /data* starts without the disk.
- **Lost passphrase:** it cannot be recovered. **Reset** (Settings → Storage)
  deletes the disk and its key, and the next boot creates a new one.
- **Separate from the saved disk:** turning encryption off brings the saved
  disk back as it was. Turning it on again unlocks the encrypted one.
- **Export and Import are off** for the encrypted disk, so it never leaves the
  browser decrypted.
- **What still shows:** the browser's storage shows which parts of the disk
  were ever written, not what they hold.
- **No tamper detection:** as with LUKS, XTS keeps the data secret but does
  not detect changes to it.
- **Needs HTTPS:** the encryption runs in the kernel's worker thread, which the
  browser only allows on a cross-origin isolated (HTTPS) page. This setup
  provides that. On plain http, the encrypted mode boots without `/data`
  rather than with an unencrypted disk.

Settings are saved per browser, so a visitor who turns encryption on keeps it.
To send someone straight to it, link `https://your-site/?crypt=1`.

## Requirements

- A Linux server (x86-64 or arm64) with Docker Engine and the Compose plugin
- Ports 80 and 443 reachable, if you use a domain with a Let's Encrypt
  certificate
- About 1 GB of disk space for the image. The server needs little memory:
  the guests run in the visitors' browsers.
- Visitors need a current Chrome, Edge, Firefox or Safari (JSPI), as on
  unkernel.dev.

## Set it up

```sh
git clone -b encrypted-boot https://github.com/Peppershade/unkernel.git
cd unkernel
cp docker/env.example docker/.env      # set SITE_ADDRESS
docker compose -f docker/compose.yaml up -d --build
```

Then open `https://SITE_ADDRESS/`. The first build takes a few minutes. It
downloads the release's kernel from npm and the distro images from GitHub,
checking them against their SHA-256 sums.

Three containers run:

- **web:** the page, the kernel and the images, on port 3000 inside Docker.
- **wisp:** the guests' network, a [Wisp](https://github.com/MercuryWorkshop/wisp-protocol)
  server, on port 5001 inside Docker.
- **caddy:** HTTPS, which proxies `/wisp/` to wisp and everything else to web.

**`SITE_ADDRESS`:**
- **A domain** pointing at the server: Caddy gets a Let's Encrypt certificate
  by itself. This is the best option.
- **The server's IP address, or `localhost`:** Caddy uses a certificate from
  its own CA, and browsers warn about it until you trust that CA's root
  certificate. Copy it out with:

  ```sh
  docker compose -f docker/compose.yaml exec caddy cat /data/caddy/pki/authorities/local/root.crt > caddy-root.crt
  ```

  Then import `caddy-root.crt` into your computer's or browser's trusted
  certificates.

## Security

The Wisp server makes TCP and UDP connections for the guests, so it is a
proxy for anyone who can use the page:

- It refuses private and loopback addresses, so guests cannot reach your
  server's own network or the other containers.
- Caddy only lets the site's own pages connect to it. Other websites' pages
  get a 403.
- Scripts can fake the Origin header, though. **On the internet, put a login
  on the site:**

  1. Create a password hash:

     ```sh
     docker run --rm public.ecr.aws/docker/library/caddy:2 caddy hash-password --plaintext 'your password'
     ```

  2. Put `AUTH_USER` and `AUTH_HASH` in `docker/.env`, writing every `$` in the
     hash as `$$`.
  3. Uncomment the `basic_auth` block in `docker/Caddyfile`.
  4. Run `docker compose -f docker/compose.yaml up -d`.

  The browser then asks for the login once, and the page's network works
  through it.

## Behind your own reverse proxy

Leave out the caddy service, and publish web's 3000 and wisp's 5001 (or
connect your proxy to the compose network). Your proxy must:

- serve the site over HTTPS
- send `/wisp/` to wisp:5001 with WebSocket upgrades, and only for requests
  whose `Origin` is the site itself
- send everything else to web:3000 as it is: the page sets its own
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy` headers.
  Don't compress the `/distros/` images, which are read with Range requests.

## Updating

The page is built from this checkout. The kernel and images come from the
release named by `UNKERNEL_RELEASE` in the `Dockerfile`, which must match the
upstream commit the checkout is based on. To move to a newer upstream
release:

1. Rebase this branch onto its tag.
2. Set `UNKERNEL_RELEASE` to that version.
3. Run `docker compose -f docker/compose.yaml up -d --build`.

Visitors keep their disks, because those are in their browsers.

To leave Debian out of the image (about 75 MiB), set `UNKERNEL_DISTROS=alpine`
in `docker/.env`.
