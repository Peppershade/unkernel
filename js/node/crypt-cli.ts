// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// `unkernel crypt ...`: create and manage encrypted data disks
// (node/crypt-disk.ts) without booting.

import fs, { readFileSync } from "node:fs";
import {
	CryptError, HEADER_SIZE, changePassphrase, createEncryptedImageFromKwsparse, decryptImage, encryptImage, makeHeader, readCryptHeader, unlockHeader,
} from "./crypt-disk.ts";
import { getPassphrase } from "./passphrase.ts";

export const CRYPT_USAGE = `Usage: unkernel crypt COMMAND [--passphrase-file FILE] ...

  create FILE [--size SIZE] [--data-template FILE.kwsparse.gz]
                        a new encrypted data disk from the data disk template
                        (SIZE such as 16G; default the template's, 4 GiB; the
                        guest grows its file system to the disk at boot)
  encrypt PLAIN.img FILE
                        an encrypted copy of an existing plain data disk
  decrypt FILE PLAIN.img
                        a plain copy of an encrypted data disk
  passwd FILE           change the passphrase (the data is not rewritten)
  grow FILE SIZE        make the disk larger (never smaller)
  info FILE             the header: size and key derivation parameters

The passphrase comes from --passphrase-file, UNKERNEL_PASSPHRASE_FILE or
UNKERNEL_PASSPHRASE, else a prompt. passwd asks for the new one at the prompt
(or takes --new-passphrase-file FILE).`;

/** "16G", "512M", "4096" (bytes) -> bytes, a multiple of 1 MiB. */
export function parseSize(s: string): number {
	const m = /^(\d+(?:\.\d+)?)\s*([KMGT]?)i?B?$/i.exec(s.trim());
	if (!m) throw new Error(`size ${JSON.stringify(s)}: use a number with K, M, G or T`);
	const mult = { "": 1, K: 2 ** 10, M: 2 ** 20, G: 2 ** 30, T: 2 ** 40 }[m[2]!.toUpperCase() as "" | "K" | "M" | "G" | "T"];
	const bytes = Math.floor((Number(m[1]) * mult) / 2 ** 20) * 2 ** 20;
	if (!bytes) throw new Error(`size ${s} is under 1 MiB`);
	return bytes;
}

export async function cryptMain(args: string[], { template }: { template: () => Uint8Array }): Promise<number> {
	const log = (m: string) => process.stderr.write(m + "\n");
	const opt = (name: string) => {
		const i = args.indexOf(`--${name}`);
		if (i < 0) return undefined;
		const v = args[i + 1];
		args.splice(i, 2);
		return v;
	};
	const passFile = opt("passphrase-file");
	const newPassFile = opt("new-passphrase-file");
	const sizeArg = opt("size");
	const tplArg = opt("data-template");
	const [cmd, a, b] = args;
	const pass = (confirm = false) => getPassphrase({ file: passFile, prompt: "Disk passphrase: ", confirm, log });
	try {
		switch (cmd) {
			case "create": {
				if (!a) break;
				const want = sizeArg ? parseSize(sizeArg) : undefined;
				const r = await createEncryptedImageFromKwsparse(a, tplArg ? readFileSync(tplArg) : template(), await pass(true), { size: want });
				log(`[host] created encrypted data disk ${a} (${r.size / 2 ** 20} MiB${want && want < r.size ? `: the template's size, the smallest possible` : ""})`);
				return 0;
			}
			case "encrypt": {
				if (!a || !b) break;
				const r = encryptImage(a, b, await pass(true));
				log(`[host] encrypted ${a} into ${b} (${r.size / 2 ** 20} MiB); check that it boots, then delete ${a} (shred it: its blocks hold the plain data)`);
				return 0;
			}
			case "decrypt": {
				if (!a || !b) break;
				const r = decryptImage(a, b, await pass());
				log(`[host] decrypted ${a} into ${b} (${r.size / 2 ** 20} MiB)`);
				return 0;
			}
			case "passwd": {
				if (!a) break;
				const old = await pass();
				unlockHeader(readCryptHeader(a), old); // fail before asking for the new one
				const next = newPassFile
					? await getPassphrase({ file: newPassFile, prompt: "", log })
					: await getPassphrase({ prompt: "New passphrase: ", confirm: true, promptOnly: true, log });
				changePassphrase(a, old, next);
				log(`[host] ${a}: passphrase changed`);
				return 0;
			}
			case "grow": {
				if (!a || !b) break;
				const h = readCryptHeader(a);
				const size = parseSize(b);
				if (size <= h.size) { log(`[host] ${a} is already ${h.size / 2 ** 20} MiB`); return size === h.size ? 0 : 1; }
				const passphrase = await pass();
				const key = unlockHeader(h, passphrase);
				try {
					const fd = fs.openSync(a, "r+");
					try {
						const hdr = makeHeader(size, key, passphrase, { logN: h.logN, r: h.r, p: h.p });
						fs.writeSync(fd, hdr, 0, hdr.length, 0);
						if (fs.fstatSync(fd).size < HEADER_SIZE + size) fs.ftruncateSync(fd, HEADER_SIZE + size);
						fs.fsyncSync(fd);
					} finally {
						fs.closeSync(fd);
					}
				} finally {
					key.fill(0);
				}
				log(`[host] ${a}: grown to ${size / 2 ** 20} MiB (the guest grows its file system at the next boot)`);
				return 0;
			}
			case "info": {
				if (!a) break;
				const h = readCryptHeader(a);
				process.stdout.write(`format: UNKCRYPT v${h.version}, AES-256-XTS (512-byte sectors), key slot AES-256-GCM\nsize: ${h.size} bytes (${h.size / 2 ** 20} MiB)\nkdf: scrypt N=2^${h.logN} r=${h.r} p=${h.p}\n`);
				return 0;
			}
		}
	} catch (e) {
		log(`[host] crypt ${cmd}: ${(e as Error).message}`);
		return e instanceof CryptError ? 2 : 1;
	}
	process.stderr.write(`${CRYPT_USAGE}\n`);
	return cmd === undefined || cmd === "help" || cmd === "--help" ? 0 : 1;
}
