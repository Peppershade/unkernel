#!/bin/sh
# SPDX-License-Identifier: MIT
# unkernel in a container: boot the distro with the encrypted data disk on
# the /data volume, created on the first start. Settings (environment):
#
#   UNKERNEL_DISTRO      alpine (default) or debian
#   UNKERNEL_MEM         guest memory in MiB (default 1024)
#   UNKERNEL_CPUS        guest CPUs (default 1; more runs each in a worker)
#   UNKERNEL_DATA        the encrypted disk image (default /data/disk.img)
#   UNKERNEL_DATA_SIZE   size of a new disk, such as 20G (default 4G)
#   UNKERNEL_FORWARDS    published guest ports, "HOSTPORT:GUESTPORT ..." (e.g. "2222:22 8080:80")
#   UNKERNEL_PASSPHRASE_FILE  read the passphrase from a file instead of the
#                        terminal; a Docker secret named unkernel_passphrase
#                        (/run/secrets/unkernel_passphrase) is used by itself
#   UNKERNEL_ARGS        more CLI options
#
# With arguments starting with "crypt" it runs `unkernel crypt ...` (passwd,
# grow, info, encrypt, decrypt); with others it passes them to the CLI after
# the defaults.
set -eu

if [ "${1:-}" = "crypt" ] || [ "${1:-}" = "unkernel" ]; then
	[ "$1" = "unkernel" ] && shift
	exec unkernel "$@"
fi

if [ -z "${UNKERNEL_PASSPHRASE_FILE:-}" ] && [ -z "${UNKERNEL_PASSPHRASE:-}" ] && [ -r /run/secrets/unkernel_passphrase ]; then
	export UNKERNEL_PASSPHRASE_FILE=/run/secrets/unkernel_passphrase
fi

data="${UNKERNEL_DATA:-/data/disk.img}"
set -- --distro "${UNKERNEL_DISTRO:-alpine}" --mem "${UNKERNEL_MEM:-1024}" \
	--data "$data" --encrypt --forward-bind 0.0.0.0 "$@"
[ -n "${UNKERNEL_CPUS:-}" ] && set -- "$@" --cpus "$UNKERNEL_CPUS"
[ -n "${UNKERNEL_DATA_SIZE:-}" ] && [ ! -e "$data" ] && set -- "$@" --data-size "$UNKERNEL_DATA_SIZE"
for f in ${UNKERNEL_FORWARDS:-}; do set -- "$@" --forward "$f"; done
# shellcheck disable=SC2086 # UNKERNEL_ARGS is split on purpose
[ -n "${UNKERNEL_ARGS:-}" ] && set -- "$@" ${UNKERNEL_ARGS}

if [ ! -t 0 ] && [ -z "${UNKERNEL_PASSPHRASE_FILE:-}" ] && [ -z "${UNKERNEL_PASSPHRASE:-}" ]; then
	echo "[unkernel] the data disk is encrypted: run the container with a terminal (docker run -it, or tty: true and stdin_open: true in compose) and attach to type the passphrase, or give it a passphrase file (a Docker secret unkernel_passphrase)" >&2
	exit 1
fi
if [ -t 0 ] && [ -z "${UNKERNEL_PASSPHRASE_FILE:-}" ] && [ -z "${UNKERNEL_PASSPHRASE:-}" ]; then
	echo "[unkernel] waiting for the disk passphrase: docker attach to this container and type it (Ctrl-P Ctrl-Q detaches)" >&2
fi
exec unkernel "$@"
