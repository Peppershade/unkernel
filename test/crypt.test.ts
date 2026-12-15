// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// js/core/crypt.ts: AES-256-XTS against Node's OpenSSL, the encrypted disk
// over a sparse store, and the passphrase header.

import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { test } from "node:test";
import { CowDisk, ZeroBase } from "../js/core/block.ts";
import { CryptError, EncryptedDisk, Xts, createCryptHeader, rewrapCryptHeader, toHex, unlockCryptHeader } from "../js/core/crypt.ts";
import { decodeKwsparse, encodeKwsparse } from "../js/core/kwsparse.ts";

function openssl(key: Uint8Array, sector: number, data: Uint8Array, encrypt: boolean): Uint8Array {
	const out = new Uint8Array(data.length);
	for (let o = 0; o < data.length; o += 512) {
		const iv = Buffer.alloc(16);
		iv.writeBigUInt64LE(BigInt(sector + o / 512));
		const c = (encrypt ? createCipheriv : createDecipheriv)("aes-256-xts", key, iv);
		out.set(c.update(data.subarray(o, o + 512)), o);
		c.final();
	}
	return out;
}

test("AES-256-XTS matches OpenSSL, both ways, at large sector numbers", () => {
	for (const sector of [0, 1, 7, 255, 256, 65537, 2 ** 32 + 5, 2 ** 40 + 3]) {
		const key = randomBytes(64), plain = randomBytes(4096);
		const mine = new Uint8Array(plain);
		new Xts(key).sectors(mine, sector, true);
		assert.deepEqual(mine, openssl(key, sector, plain, true), `encrypt at sector ${sector}`);
		new Xts(key).sectors(mine, sector, false);
		assert.deepEqual(mine, new Uint8Array(plain), `decrypt at sector ${sector}`);
	}
});

test("a zero sector in the store reads as zeros", () => {
	const b = new Uint8Array(1024);
	new Xts(randomBytes(64)).sectors(b, 3, false);
	assert.deepEqual(b, new Uint8Array(1024));
});

test("an encrypted disk over a sparse store: template, writes, discards, the store holds no plaintext", async () => {
	const key = randomBytes(64);
	const inner = new CowDisk(new ZeroBase(1 << 20));
	const d = new EncryptedDisk(inner, toHex(key));
	assert.equal(await d.isBlank(), true);
	const blocks = new Map([[0, new Uint8Array(4096).fill(0x41)], [3, randomBytes(4096)]]);
	await d.fill(decodeKwsparse(encodeKwsparse({ size: 1 << 20, blockSize: 4096, blocks })));
	assert.equal(await d.isBlank(), false);
	const b = new Uint8Array(4096);
	await d.read(0, [b]);
	assert.deepEqual(b, new Uint8Array(4096).fill(0x41));
	await d.read(3 * 4096, [b.subarray(0, 512), b.subarray(512)]);
	assert.deepEqual(b, new Uint8Array(blocks.get(3)!));
	const raw = new Uint8Array(4096);
	await inner.read(0, [raw]);
	assert.notDeepEqual(raw, new Uint8Array(4096).fill(0x41));
	assert.deepEqual(raw.subarray(0, 512), openssl(key, 0, new Uint8Array(512).fill(0x41), true));
	// Writes leave the caller's views alone; odd view splits.
	const w = randomBytes(8192), copy = new Uint8Array(w);
	await d.write(512 * 20, [w.subarray(0, 700), w.subarray(700)]);
	assert.deepEqual(new Uint8Array(w), copy);
	const back = new Uint8Array(8192);
	await d.read(512 * 20, [back]);
	assert.deepEqual(back, copy);
	// A discard reads back as zeros.
	await d.discard(0, 4096);
	await d.read(0, [b]);
	assert.deepEqual(b, new Uint8Array(4096));
});

test("the header: unlock, wrong passphrase, tampering, a new passphrase", async () => {
	const { header, key } = await createCryptHeader("correct horse", 1 << 30, { iterations: 1000 });
	assert.deepEqual(await unlockCryptHeader(header, "correct horse"), key);
	await assert.rejects(unlockCryptHeader(header, "wrong"), CryptError);
	await assert.rejects(unlockCryptHeader({ ...header, size: 2 << 30 }, "correct horse"), CryptError);
	const json = JSON.parse(JSON.stringify(header));
	assert.deepEqual(await unlockCryptHeader(json, "correct horse"), key);
	const next = await rewrapCryptHeader(header, "correct horse", "battery staple");
	assert.deepEqual(await unlockCryptHeader(next, "battery staple"), key);
	await assert.rejects(unlockCryptHeader(next, "correct horse"), CryptError);
});
