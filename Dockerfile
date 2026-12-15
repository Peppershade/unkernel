# SPDX-License-Identifier: MIT
# The unkernel web page (the desktop of unkernel.dev), self-hosted: the page,
# its kernel and distro images, and a Wisp server for the guests' network.
# Each visitor's Linux runs in their own browser; its data disk is kept in
# the browser (fresh, saved, or encrypted with a passphrase: Settings,
# Storage). docker/README.md has the setup; in short:
#
#   SITE_ADDRESS=unkernel.example.com docker compose -f docker/compose.yaml up -d --build
#
# The page is built from this checkout (web/, js/); the kernel (unkernel.wasm),
# the GL and Vulkan helpers and the distro images come prebuilt from the
# release UNKERNEL_RELEASE, which must match the upstream commit this
# checkout is based on (the page checks the kernel's ABI).

# public.ecr.aws mirrors Docker's official images without Docker Hub's pull limits.
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:24-bookworm-slim
ARG UNKERNEL_RELEASE=0.3.0-261211-8c60aa6

FROM ${NODE_IMAGE} AS build
ARG UNKERNEL_RELEASE
# alpine,debian: the distros the page offers (Debian adds about 75 MiB).
ARG UNKERNEL_DISTROS=alpine,debian
WORKDIR /src
RUN corepack enable
COPY docker/fetch-release.mjs /tmp/
RUN UNKERNEL_DISTROS="${UNKERNEL_DISTROS}" node /tmp/fetch-release.mjs "${UNKERNEL_RELEASE}" /release
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY web/package.json web/
RUN pnpm install --frozen-lockfile
COPY . .
RUN rm -f js/unkernel.wasm js/virgl.wasm \
	&& cd web \
	&& KW_KERNEL=/release/unkernel.wasm KW_DISTROS=/release/distros KW_GL=/release/gl KW_VK=/release/vk \
	   KW_WISP=/wisp/ KW_LOCAL=0 pnpm build

FROM ${NODE_IMAGE}
LABEL org.opencontainers.image.title="unkernel web (self-hosted)" \
	org.opencontainers.image.description="The unkernel desktop page with its kernel, distros and a Wisp server; data disks fresh, saved or encrypted in the browser" \
	org.opencontainers.image.licenses="MIT AND GPL-2.0-only"
RUN npm install -g @mercuryworkshop/wisp-js@0.5.4 && npm cache clean --force
COPY --from=build /src/web/.output /app
COPY docker/start.sh /usr/local/bin/unkernel-start
RUN chmod 755 /usr/local/bin/unkernel-start
USER node
WORKDIR /app
ENV NODE_ENV=production
EXPOSE 3000 5001
CMD ["unkernel-start", "web"]
