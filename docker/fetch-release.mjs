// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// The page's prebuilt parts from an unkernel release, for the image's build
// stage: node docker/fetch-release.mjs VERSION OUTDIR
//   OUTDIR/unkernel.wasm         the base bundle (the npm package's)
//   OUTDIR/gl/virgl.{mjs,wasm}   the guest GL renderer
//   OUTDIR/vk/kwvk-naga.wasm     the guest Vulkan translator
//   OUTDIR/distros/              distros.json and the images it lists, from
//                                the GitHub release, checked against its SHA-256s
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const [version, out] = process.argv.slice(2);
if (!version || !out) throw new Error("usage: fetch-release.mjs VERSION OUTDIR");
const release = `https://github.com/pithings/unkernel/releases/download/v${version}`;
for (const d of ["gl", "vk", "distros", "npm"]) mkdirSync(path.join(out, d), { recursive: true });

execFileSync("npm", ["pack", "--silent", `unkernel@${version}`], { cwd: path.join(out, "npm"), stdio: ["ignore", "ignore", "inherit"] });
execFileSync("tar", ["xzf", `unkernel-${version}.tgz`], { cwd: path.join(out, "npm") });
const dist = path.join(out, "npm/package/dist");
copyFileSync(path.join(dist, "unkernel.wasm"), path.join(out, "unkernel.wasm"));
for (const f of ["virgl.mjs", "virgl.wasm"]) copyFileSync(path.join(dist, f), path.join(out, "gl", f));
copyFileSync(path.join(dist, "kwvk-naga.wasm"), path.join(out, "vk/kwvk-naga.wasm"));

async function get(url) {
	const r = await fetch(url);
	if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
	return new Uint8Array(await r.arrayBuffer());
}
const index = await get(`${release}/distros.json`);
writeFileSync(path.join(out, "distros/distros.json"), index);
const want = (process.env.UNKERNEL_DISTROS || "alpine,debian").split(",").map((s) => s.trim()).filter(Boolean);
for (const d of JSON.parse(new TextDecoder().decode(index)).distros) {
	if (!want.includes(d.name)) continue;
	const bytes = await get(`${release}/${d.file}`);
	const sum = createHash("sha256").update(bytes).digest("hex");
	if (bytes.length !== d.size || sum !== d.sha256) throw new Error(`${d.file}: size or SHA-256 differs from distros.json`);
	writeFileSync(path.join(out, "distros", d.file), bytes);
	console.log(`${d.file}: ${(bytes.length / 1048576).toFixed(1)} MiB, sha256 ok`);
}
