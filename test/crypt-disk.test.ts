// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// Encrypted data disks (js/node/crypt-disk.ts): the header, the key slot,
// sector encryption, and the conversions, on small images (no kernel).

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { FileDisk } from "../js/node/disk.ts";
import {
	CryptError, EncryptedFileDisk, HEADER_SIZE, changePassphrase, createEncryptedImageFromKwsparse, decryptImage, encryptImage, isEncryptedImage, makeHeader, readCryptHeader, unlockImage,
} from "../js/node/crypt-disk.ts";

// A cheap KDF for tests: the format records it, unlocking reads it back.
const kdf = { logN: 10, r: 8, p: 1 };
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "kwcrypt-"));

function pattern(len: number, seed: number): Uint8Array {
	const b = new Uint8Array(len);
	for (let i = 0; i < len; i++) b[i] = (i * 31 + seed * 7 + (i >> 9)) & 255;
	return b;
}

async function newDisk(dir: string, pass = "pw"): Promise<{ file: string; key: string; template: Uint8Array }> {
	const blocks = new Map<number, Uint8Array>([[0, pattern(4096, 1)], [5, pattern(4096, 2)]]);
	const template = encodeKwsparse({ size: 1 << 20, blockSize: 4096, blocks });
	const file = path.join(dir, "enc.img");
	await createEncryptedImageFromKwsparse(file, template, pass, { kdf });
	return { file, key: unlockImage(file, pass), template };
}

test("a new disk reads as its template, and never-written sectors as zeros", async () => {
	const dir = tmp();
	const { file, key } = await newDisk(dir);
	assert.ok(isEncryptedImage(file));
	assert.equal(fs.statSync(file).size, HEADER_SIZE + (1 << 20));
	const d = new EncryptedFileDisk(file, key);
	assert.equal(d.size, 1 << 20);
	const b = new Uint8Array(4096);
	d.read(0, [b]);
	assert.deepEqual(b, pattern(4096, 1));
	d.read(5 * 4096, [b.subarray(0, 1024), b.subarray(1024)]); // split views
	assert.deepEqual(b, pattern(4096, 2));
	d.read(3 * 4096, [b]);
	assert.deepEqual(b, new Uint8Array(4096));
	d.close();
	// The template's bytes are not in the file.
	const raw = fs.readFileSync(file);
	assert.equal(raw.indexOf(Buffer.from(pattern(4096, 1).subarray(0, 64))), -1);
});

test("writes round-trip, leave the caller's views alone and persist across opens", async () => {
	const dir = tmp();
	const { file, key } = await newDisk(dir);
	const d = new EncryptedFileDisk(file, key);
	const data = pattern(8192, 9), copy = new Uint8Array(data);
	d.write(512 * 7, [data.subarray(0, 100), data.subarray(100, 4096), data.subarray(4096)]);
	assert.deepEqual(data, copy);
	d.flush();
	d.close();
	const e = new EncryptedFileDisk(file, key);
	const back = new Uint8Array(8192);
	e.read(512 * 7, [back]);
	assert.deepEqual(back, copy);
	e.close();
	assert.equal(fs.readFileSync(file).indexOf(Buffer.from(copy.subarray(0, 64))), -1);
});

test("the same plaintext in two sectors encrypts differently (tweak per sector)", async () => {
	const dir = tmp();
	const { file, key } = await newDisk(dir);
	const d = new EncryptedFileDisk(file, key);
	const s = pattern(512, 3);
	d.write(512 * 100, [s, s]);
	d.close();
	const raw = fs.readFileSync(file);
	const a = raw.subarray(HEADER_SIZE + 512 * 100, HEADER_SIZE + 512 * 101), b = raw.subarray(HEADER_SIZE + 512 * 101, HEADER_SIZE + 512 * 102);
	assert.notDeepEqual(a, b);
});

test("a wrong passphrase or a changed header fails the unlock", async () => {
	const dir = tmp();
	const { file } = await newDisk(dir);
	assert.throws(() => unlockImage(file, "nope"), CryptError);
	const fd = fs.openSync(file, "r+");
	fs.writeSync(fd, Buffer.from([0xff]), 0, 1, 16); // the size field, authenticated by the key slot
	fs.closeSync(fd);
	assert.throws(() => unlockImage(file, "pw"), CryptError);
});

test("changePassphrase keeps the key; encrypt and decrypt copy the content", async () => {
	const dir = tmp();
	const { file, key } = await newDisk(dir);
	changePassphrase(file, "pw", "new");
	assert.throws(() => unlockImage(file, "pw"), CryptError);
	assert.equal(unlockImage(file, "new"), key);
	const plain = path.join(dir, "plain.img");
	decryptImage(file, plain, "new");
	const p = new FileDisk(plain, { readOnly: true });
	const b = new Uint8Array(4096);
	p.read(5 * 4096, [b]);
	assert.deepEqual(b, pattern(4096, 2));
	p.close();
	const again = path.join(dir, "again.img");
	encryptImage(plain, again, "x", { kdf });
	const d = new EncryptedFileDisk(again, unlockImage(again, "x"));
	d.read(0, [b]);
	assert.deepEqual(b, pattern(4096, 1));
	d.close();
	assert.throws(() => encryptImage(plain, again, "x", { kdf }), /EEXIST/); // never replaces a disk
});

test("the header records the size and KDF", () => {
	const dir = tmp();
	const file = path.join(dir, "h.img");
	fs.writeFileSync(file, makeHeader(1 << 30, new Uint8Array(64), "pw", kdf));
	const h = readCryptHeader(file);
	assert.equal(h.size, 1 << 30);
	assert.equal(h.logN, 10);
	assert.throws(() => readCryptHeader(fs.realpathSync(path.join(dir, ".."))), Error);
});
