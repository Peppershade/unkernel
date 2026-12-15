# SPDX-License-Identifier: MIT
# unkernel in a container, with its persistent data disk encrypted at rest.
# docker/README.md has the server setup; in short:
#
#   docker compose -f docker/compose.yaml up -d --build
#   docker attach unkernel        # type the disk passphrase, Ctrl-P Ctrl-Q detaches
#
# The SDK and CLI are built from this checkout (js/); the kernel
# (unkernel.wasm) and the guest renderers come from the npm release named by
# UNKERNEL_RELEASE, which must match the commit this checkout is based on
# (their ABI is checked at boot); the distro images from the same GitHub
# release.

# Node 24.20 or later; public.ecr.aws/docker/library/node:24-bookworm-slim is
# the same image without Docker Hub's pull limits.
ARG NODE_IMAGE=node:24-bookworm-slim
ARG UNKERNEL_RELEASE=0.3.0-261211-8c60aa6

FROM ${NODE_IMAGE} AS build
ARG UNKERNEL_RELEASE
WORKDIR /src
RUN corepack enable
# The released kernel bundle and renderers (prebuilt: building the kernel takes a patched LLVM).
RUN mkdir -p /release && cd /release \
	&& npm pack --silent "unkernel@${UNKERNEL_RELEASE}" \
	&& tar xzf unkernel-*.tgz \
	&& mkdir -p /release/gl && cp package/dist/virgl.mjs package/dist/virgl.wasm /release/gl/
COPY package.json pnpm-lock.yaml tsconfig.json build.config.ts LICENSE LICENSE-MIT THIRD-PARTY.md ./
RUN pnpm install --ignore-workspace --no-frozen-lockfile
COPY js ./js
# js/unkernel.wasm and js/virgl.wasm are symlinks into vendor/ (a source build): use the release's.
RUN rm -f js/unkernel.wasm js/virgl.wasm \
	&& npm pkg set version="${UNKERNEL_RELEASE}" \
	&& UNKERNEL_BUNDLE=/release/package/dist/unkernel.wasm UNKERNEL_GL=/release/gl UNKERNEL_VK=/release/package/dist/kwvk-naga.wasm pnpm build \
	&& mkdir -p /out && npm pack --silent --pack-destination /out

FROM ${NODE_IMAGE}
ARG UNKERNEL_RELEASE
# Distros baked into the image (comma-separated: alpine, debian; debian adds about 78 MB).
ARG UNKERNEL_DISTROS=alpine
LABEL org.opencontainers.image.title="unkernel (encrypted data disk)" \
	org.opencontainers.image.description="Linux on WebAssembly with an encrypted persistent disk, unlocked at boot" \
	org.opencontainers.image.licenses="MIT AND GPL-2.0-only"
COPY --from=build /out/unkernel-*.tgz /tmp/
RUN npm install -g /tmp/unkernel-*.tgz && rm /tmp/unkernel-*.tgz && npm cache clean --force
# The distro images, fetched and verified now so a boot needs no download.
ENV UNKERNEL_CACHE_DIR=/opt/unkernel/cache
RUN cd "$(npm root -g)/unkernel" && PREFETCH="${UNKERNEL_DISTROS}" node --input-type=module \
	-e 'const u = await import("./dist/node.mjs"); for (const d of process.env.PREFETCH.split(",")) console.log(await u.fetchDistro(d));' 
COPY docker/entrypoint.sh /usr/local/bin/unkernel-entrypoint
RUN chmod 755 /usr/local/bin/unkernel-entrypoint && mkdir -p /data && chown node:node /data /opt/unkernel/cache -R
USER node
VOLUME /data
WORKDIR /data
ENTRYPOINT ["unkernel-entrypoint"]
