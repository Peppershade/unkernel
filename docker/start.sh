#!/bin/sh
# SPDX-License-Identifier: MIT
# unkernel-start web | wisp: one of the image's two servers.
#   web   the page (Nitro, port 3000): HTML, the kernel, the distro images
#   wisp  the Wisp server (port 5001) the page's guests reach the internet
#         through. It refuses private and loopback addresses (WISP_OPTIONS,
#         JSON, wisp-js's options, replaces that), so a guest cannot reach
#         this server's own network; anyone who can open the page can use it
#         as a TCP and UDP proxy, so keep the site private (docker/README.md).
set -eu
case "${1:-web}" in
web) exec env PORT="${PORT:-3000}" HOST="${HOST:-0.0.0.0}" node /app/server/index.mjs ;;
wisp) exec wisp-js-server -H 0.0.0.0 -P "${WISP_PORT:-5001}" -L "${WISP_LOG:-WARN}" \
	-O "${WISP_OPTIONS:-{\"allow_private_ips\":false,\"allow_loopback_ips\":false}}" ;;
*) exec "$@" ;;
esac
