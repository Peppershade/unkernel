// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// An encrypted disk, in any host (browsers, workers, Node): every 512-byte
// sector of an inner BlockDevice is AES-256-XTS encrypted, tweak = the
// sector number (128-bit little-endian, as dm-crypt's plain64), under a
// random 512-bit master key. The key is kept wrapped (AES-256-GCM) under a
// key PBKDF2-SHA256 derives from a passphrase: a CryptHeader, which the
// caller stores apart from the disk (the page: IndexedDB, web/src/crypt.ts).
//
// A sector stored as 512 zero bytes was never written and reads as zeros,
// so the inner disk can be a sparse store that reads zeros where nothing was
// written (a CowDisk or OpfsDisk over a zero base): discard and write-zeroes
// pass through and read back as zeros, as they must. The store shows which
// sectors were ever written, not what they hold. As with LUKS, XTS keeps the
// data confidential but does not authenticate it.
//
// AES is implemented here (T-tables): WebCrypto has no XTS (nor ECB), and a
// disk read must not wait for a promise per block. test/crypt.test.ts checks
// it against Node's OpenSSL aes-256-xts.

import type { BlockDevice, DiskSnapshotState, MaybePromise } from "./block.ts";
import type { KwsparseImage } from "./kwsparse.ts";

const SECTOR = 512;

// --- AES-256 -----------------------------------------------------------------

const SBOX = new Uint8Array(256), INV = new Uint8Array(256);
const TE = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)] as const;
const TD = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)] as const;
{
	const xt = (a: number) => ((a << 1) ^ (a & 0x80 ? 0x11b : 0)) & 0xff;
	const mul = (a: number, b: number) => { let r = 0; while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; } return r; };
	// The S-box: the multiplicative inverse in GF(2^8), then the affine map.
	for (let i = 0; i < 256; i++) {
		let inv = 0;
		if (i) for (let j = 1; j < 256; j++) if (mul(i, j) === 1) { inv = j; break; }
		let s = inv;
		for (let k = 1; k < 5; k++) s ^= ((inv << k) | (inv >> (8 - k))) & 0xff;
		s ^= 0x63;
		SBOX[i] = s;
		INV[s] = i;
	}
	for (let i = 0; i < 256; i++) {
		const s = SBOX[i]!, e = (mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3);
		const v = INV[i]!, d = (mul(v, 14) << 24) | (mul(v, 9) << 16) | (mul(v, 13) << 8) | mul(v, 11);
		for (let r = 0; r < 4; r++) {
			TE[r]![i] = ((e >>> (8 * r)) | (e << (32 - 8 * r))) >>> 0;
			TD[r]![i] = ((d >>> (8 * r)) | (d << (32 - 8 * r))) >>> 0;
		}
	}
}

const ROUNDS = 14;

/** AES-256 with both key schedules; encrypts and decrypts 16-byte blocks in place (big-endian words). */
class Aes256 {
	readonly ek = new Uint32Array(4 * (ROUNDS + 1));
	readonly dk = new Uint32Array(4 * (ROUNDS + 1));

	constructor(key: Uint8Array) {
		if (key.length !== 32) throw new Error("AES-256 needs a 32-byte key");
		const ek = this.ek, n = ek.length;
		for (let i = 0; i < 8; i++) ek[i] = ((key[4 * i]! << 24) | (key[4 * i + 1]! << 16) | (key[4 * i + 2]! << 8) | key[4 * i + 3]!) >>> 0;
		let rcon = 1;
		for (let i = 8; i < n; i++) {
			let t = ek[i - 1]!;
			if (i % 8 === 0) {
				t = ((SBOX[(t >>> 16) & 255]! << 24) | (SBOX[(t >>> 8) & 255]! << 16) | (SBOX[t & 255]! << 8) | SBOX[t >>> 24]!) ^ (rcon << 24);
				rcon = ((rcon << 1) ^ (rcon & 0x80 ? 0x11b : 0)) & 0xff;
			} else if (i % 8 === 4) {
				t = (SBOX[t >>> 24]! << 24) | (SBOX[(t >>> 16) & 255]! << 16) | (SBOX[(t >>> 8) & 255]! << 8) | SBOX[t & 255]!;
			}
			ek[i] = (ek[i - 8]! ^ t) >>> 0;
		}
		// The equivalent inverse cipher: the round keys reversed, InvMixColumns on the middle ones.
		const dk = this.dk;
		for (let r = 0; r <= ROUNDS; r++) {
			for (let c = 0; c < 4; c++) {
				const w = ek[4 * (ROUNDS - r) + c]!;
				dk[4 * r + c] = r === 0 || r === ROUNDS ? w
					: (TD[0][SBOX[w >>> 24]!]! ^ TD[1][SBOX[(w >>> 16) & 255]!]! ^ TD[2][SBOX[(w >>> 8) & 255]!]! ^ TD[3][SBOX[w & 255]!]!) >>> 0;
			}
		}
	}

	/** One block of `b` at `o` (16 bytes), in place. */
	encrypt(b: Uint8Array, o: number): void {
		const k = this.ek, [T0, T1, T2, T3] = TE;
		let s0 = rd(b, o) ^ k[0]!, s1 = rd(b, o + 4) ^ k[1]!, s2 = rd(b, o + 8) ^ k[2]!, s3 = rd(b, o + 12) ^ k[3]!;
		let i = 4;
		for (let r = 1; r < ROUNDS; r++, i += 4) {
			const t0 = T0[s0 >>> 24]! ^ T1[(s1 >>> 16) & 255]! ^ T2[(s2 >>> 8) & 255]! ^ T3[s3 & 255]! ^ k[i]!;
			const t1 = T0[s1 >>> 24]! ^ T1[(s2 >>> 16) & 255]! ^ T2[(s3 >>> 8) & 255]! ^ T3[s0 & 255]! ^ k[i + 1]!;
			const t2 = T0[s2 >>> 24]! ^ T1[(s3 >>> 16) & 255]! ^ T2[(s0 >>> 8) & 255]! ^ T3[s1 & 255]! ^ k[i + 2]!;
			const t3 = T0[s3 >>> 24]! ^ T1[(s0 >>> 16) & 255]! ^ T2[(s1 >>> 8) & 255]! ^ T3[s2 & 255]! ^ k[i + 3]!;
			s0 = t0; s1 = t1; s2 = t2; s3 = t3;
		}
		const S = SBOX;
		wr(b, o, (S[s0 >>> 24]! << 24 | S[(s1 >>> 16) & 255]! << 16 | S[(s2 >>> 8) & 255]! << 8 | S[s3 & 255]!) ^ k[i]!);
		wr(b, o + 4, (S[s1 >>> 24]! << 24 | S[(s2 >>> 16) & 255]! << 16 | S[(s3 >>> 8) & 255]! << 8 | S[s0 & 255]!) ^ k[i + 1]!);
		wr(b, o + 8, (S[s2 >>> 24]! << 24 | S[(s3 >>> 16) & 255]! << 16 | S[(s0 >>> 8) & 255]! << 8 | S[s1 & 255]!) ^ k[i + 2]!);
		wr(b, o + 12, (S[s3 >>> 24]! << 24 | S[(s0 >>> 16) & 255]! << 16 | S[(s1 >>> 8) & 255]! << 8 | S[s2 & 255]!) ^ k[i + 3]!);
	}

	decrypt(b: Uint8Array, o: number): void {
		const k = this.dk, [T0, T1, T2, T3] = TD;
		let s0 = rd(b, o) ^ k[0]!, s1 = rd(b, o + 4) ^ k[1]!, s2 = rd(b, o + 8) ^ k[2]!, s3 = rd(b, o + 12) ^ k[3]!;
		let i = 4;
		for (let r = 1; r < ROUNDS; r++, i += 4) {
			const t0 = T0[s0 >>> 24]! ^ T1[(s3 >>> 16) & 255]! ^ T2[(s2 >>> 8) & 255]! ^ T3[s1 & 255]! ^ k[i]!;
			const t1 = T0[s1 >>> 24]! ^ T1[(s0 >>> 16) & 255]! ^ T2[(s3 >>> 8) & 255]! ^ T3[s2 & 255]! ^ k[i + 1]!;
			const t2 = T0[s2 >>> 24]! ^ T1[(s1 >>> 16) & 255]! ^ T2[(s0 >>> 8) & 255]! ^ T3[s3 & 255]! ^ k[i + 2]!;
			const t3 = T0[s3 >>> 24]! ^ T1[(s2 >>> 16) & 255]! ^ T2[(s1 >>> 8) & 255]! ^ T3[s0 & 255]! ^ k[i + 3]!;
			s0 = t0; s1 = t1; s2 = t2; s3 = t3;
		}
		const S = INV;
		wr(b, o, (S[s0 >>> 24]! << 24 | S[(s3 >>> 16) & 255]! << 16 | S[(s2 >>> 8) & 255]! << 8 | S[s1 & 255]!) ^ k[i]!);
		wr(b, o + 4, (S[s1 >>> 24]! << 24 | S[(s0 >>> 16) & 255]! << 16 | S[(s3 >>> 8) & 255]! << 8 | S[s2 & 255]!) ^ k[i + 1]!);
		wr(b, o + 8, (S[s2 >>> 24]! << 24 | S[(s1 >>> 16) & 255]! << 16 | S[(s0 >>> 8) & 255]! << 8 | S[s3 & 255]!) ^ k[i + 2]!);
		wr(b, o + 12, (S[s3 >>> 24]! << 24 | S[(s2 >>> 16) & 255]! << 16 | S[(s1 >>> 8) & 255]! << 8 | S[s0 & 255]!) ^ k[i + 3]!);
	}
}

const rd = (b: Uint8Array, o: number) => ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
function wr(b: Uint8Array, o: number, v: number): void {
	b[o] = v >>> 24; b[o + 1] = v >>> 16; b[o + 2] = v >>> 8; b[o + 3] = v;
}

// --- XTS ---------------------------------------------------------------------

/** AES-256-XTS over 512-byte sectors, the key as OpenSSL's aes-256-xts takes it (64 bytes: data key, tweak key). */
export class Xts {
	#data: Aes256;
	#tweak: Aes256;
	#t = new Uint8Array(16);

	constructor(key: Uint8Array) {
		if (key.length !== 64) throw new Error("AES-256-XTS needs a 64-byte key");
		this.#data = new Aes256(key.subarray(0, 32));
		this.#tweak = new Aes256(key.subarray(32, 64));
	}

	/** Encrypt or decrypt whole sectors of `buf` in place; `sector` is the number of buf's first sector. */
	sectors(buf: Uint8Array, sector: number, encrypt: boolean): void {
		if (buf.length % SECTOR) throw new Error(`XTS: ${buf.length} bytes, not whole sectors`);
		const t = this.#t;
		for (let o = 0; o < buf.length; o += SECTOR, sector++) {
			if (!encrypt && isZero(buf, o, SECTOR)) continue; // never written: reads as zeros
			t.fill(0);
			let n = sector;
			for (let i = 0; i < 8 && n > 0; i++) { t[i] = n % 256; n = Math.floor(n / 256); }
			this.#tweak.encrypt(t, 0);
			for (let j = o; j < o + SECTOR; j += 16) {
				for (let i = 0; i < 16; i++) buf[j + i]! ^= t[i]!;
				if (encrypt) this.#data.encrypt(buf, j); else this.#data.decrypt(buf, j);
				for (let i = 0; i < 16; i++) buf[j + i]! ^= t[i]!;
				// t *= x in GF(2^128), little-endian.
				let carry = 0;
				for (let i = 0; i < 16; i++) { const v = t[i]!; t[i] = ((v << 1) | carry) & 255; carry = v >> 7; }
				if (carry) t[0]! ^= 0x87;
			}
		}
	}
}

function isZero(b: Uint8Array, o: number, n: number): boolean {
	for (let i = o; i < o + n; i++) if (b[i]) return false;
	return true;
}

// --- The disk ----------------------------------------------------------------

const isPromise = <T>(x: MaybePromise<T>): x is Promise<T> => typeof (x as Promise<T>)?.then === "function";

/**
 * An inner BlockDevice with its sectors AES-256-XTS encrypted (the file's
 * header). The same size and flags; flushes, discards, write-zeroes and
 * snapshots go to the inner disk.
 */
export class EncryptedDisk implements BlockDevice {
	readonly inner: BlockDevice;
	readonly encrypted = true;
	#xts: Xts;

	constructor(inner: BlockDevice, key: Uint8Array | string) {
		this.inner = inner;
		this.#xts = new Xts(typeof key === "string" ? fromHex(key) : key);
	}

	get size(): number { return this.inner.size; }
	get flags(): number | undefined { return this.inner.flags; }
	get readOnly(): boolean | undefined { return this.inner.readOnly; }
	get blockSize(): number | undefined { return this.inner.blockSize; }
	get persistent(): boolean | undefined { return this.inner.persistent; }
	get flushSeq(): number | undefined { return this.inner.flushSeq; }
	get saving(): Promise<void> | null | undefined { return this.inner.saving; }
	/** For the page's status lines: the inner store's (CowDisk, OpfsDisk). */
	get notice(): string | undefined { return (this.inner as { notice?: string }).notice; }

	read(off: number, views: Uint8Array[]): MaybePromise<void> {
		if (off % SECTOR) throw new Error(`encrypted disk: unaligned read at ${off}`);
		const r = this.inner.read(off, views);
		return isPromise(r) ? r.then(() => this.#decrypt(off, views)) : this.#decrypt(off, views);
	}

	#decrypt(off: number, views: Uint8Array[]): void {
		if (views.every((v) => v.length % SECTOR === 0)) {
			let s = off / SECTOR;
			for (const v of views) { this.#xts.sectors(v, s, false); s += v.length / SECTOR; }
			return;
		}
		const buf = concat(views);
		this.#xts.sectors(buf, off / SECTOR, false);
		let o = 0;
		for (const v of views) { v.set(buf.subarray(o, o + v.length)); o += v.length; }
	}

	write(off: number, views: Uint8Array[]): MaybePromise<unknown> {
		if (off % SECTOR) throw new Error(`encrypted disk: unaligned write at ${off}`);
		const buf = concat(views, true); // never in place: the views are the guest's memory
		this.#xts.sectors(buf, off / SECTOR, true);
		return this.inner.write(off, [buf]);
	}

	flush(): MaybePromise<unknown> { return this.inner.flush?.(); }
	discard(off: number, len: number): MaybePromise<unknown> { return this.inner.discard?.(off, len); }
	writeZeroes(off: number, len: number): MaybePromise<unknown> { return this.inner.writeZeroes?.(off, len); }
	whenFlushed(after: number): Promise<void> { return this.inner.whenFlushed?.(after) ?? Promise.resolve(); }
	directRead(): undefined { return undefined; } // another thread could not decrypt

	snapshotState(): DiskSnapshotState {
		if (!this.inner.snapshotState) throw new Error("the encrypted disk's store cannot be in a snapshot");
		const s = this.inner.snapshotState();
		return { ...s, identity: `crypt ${s.identity}` };
	}

	snapshotSeal(): { state: DiskSnapshotState; done: Promise<void> } {
		if (!this.inner.snapshotSeal) throw new Error("the encrypted disk's store cannot be in a snapshot");
		const r = this.inner.snapshotSeal();
		return { state: { ...r.state, identity: `crypt ${r.state.identity}` }, done: r.done };
	}

	close(): MaybePromise<void> { return (this.inner as { close?: () => MaybePromise<void> }).close?.(); }

	/**
	 * A new disk: whether nothing was ever written (the ext4 superblock's
	 * sector, at 1024, is zero in the store), so fill() must write the template.
	 */
	async isBlank(): Promise<boolean> {
		const s = new Uint8Array(SECTOR);
		await this.inner.read(1024, [s]);
		return isZero(s, 0, SECTOR);
	}

	/** Write a kwsparse template's blocks (the empty file system) through the encryption. */
	async fill(tpl: KwsparseImage): Promise<number> {
		for (let i = 0; i < tpl.indices.length; i++) {
			const off = tpl.indices[i]! * tpl.blockSize;
			if (off + tpl.blockSize > this.size) continue;
			await this.write(off, [tpl.block(i)]);
		}
		await this.flush();
		return tpl.indices.length;
	}
}

function concat(views: Uint8Array[], copy = false): Uint8Array {
	if (views.length === 1 && !copy) return views[0]!;
	const out = new Uint8Array(views.reduce((n, v) => n + v.length, 0));
	let o = 0;
	for (const v of views) { out.set(v, o); o += v.length; }
	return out;
}

// --- The key and its header ---------------------------------------------------

export class CryptError extends Error {
	override name = "CryptError";
}

/** What unlocks an encrypted disk (plain data: JSON or structured clone). */
export interface CryptHeader {
	v: 1;
	cipher: "aes-256-xts";
	/** The disk's size in bytes when the header was made (authenticated with the key). */
	size: number;
	kdf: { name: "PBKDF2"; hash: "SHA-256"; iterations: number; salt: string };
	/** The master key wrapped with AES-256-GCM: nonce and ciphertext with its tag, base64. */
	wrap: { iv: string; data: string };
}

/** PBKDF2 iterations for a new header (OWASP's 2023 figure for SHA-256; about half a second). */
export const PBKDF2_ITERATIONS = 600_000;

const b64 = (b: Uint8Array): string => { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s); };
const unb64 = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function fromHex(s: string): Uint8Array {
	if (!/^[0-9a-f]*$/i.test(s) || s.length % 2) throw new CryptError("not a hex key");
	const b = new Uint8Array(s.length / 2);
	for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
	return b;
}

const aad = (h: Pick<CryptHeader, "v" | "cipher" | "size" | "kdf">) =>
	new TextEncoder().encode(`unkernel-crypt ${h.v} ${h.cipher} ${h.size} ${h.kdf.name} ${h.kdf.hash} ${h.kdf.iterations} ${h.kdf.salt}`);

async function kek(passphrase: string, kdf: CryptHeader["kdf"]): Promise<CryptoKey> {
	const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
	return crypto.subtle.deriveKey({ name: "PBKDF2", hash: kdf.hash, iterations: kdf.iterations, salt: unb64(kdf.salt) }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/** A new random master key and its header under `passphrase`. */
export async function createCryptHeader(passphrase: string, size: number, { iterations = PBKDF2_ITERATIONS, key }: { iterations?: number; key?: Uint8Array } = {}): Promise<{ header: CryptHeader; key: Uint8Array }> {
	if (!passphrase) throw new CryptError("the passphrase is empty");
	const master = key ?? crypto.getRandomValues(new Uint8Array(64));
	const base = { v: 1, cipher: "aes-256-xts", size, kdf: { name: "PBKDF2", hash: "SHA-256", iterations, salt: b64(crypto.getRandomValues(new Uint8Array(32))) } } as const;
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(base) }, await kek(passphrase, base.kdf), master as Uint8Array<ArrayBuffer>));
	return { header: { ...base, kdf: { ...base.kdf }, wrap: { iv: b64(iv), data: b64(data) } }, key: master };
}

/** The master key in `header`, or a CryptError (a wrong passphrase, or a changed header). */
export async function unlockCryptHeader(header: CryptHeader, passphrase: string): Promise<Uint8Array> {
	if (header?.v !== 1 || header.cipher !== "aes-256-xts" || header.kdf?.name !== "PBKDF2") throw new CryptError("not an encrypted disk header this page knows");
	try {
		const key = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(header.wrap.iv), additionalData: aad(header) }, await kek(passphrase, header.kdf), unb64(header.wrap.data));
		return new Uint8Array(key);
	} catch {
		throw new CryptError("wrong passphrase");
	}
}

/** The same key under a new passphrase (the disk is not rewritten). */
export async function rewrapCryptHeader(header: CryptHeader, oldPassphrase: string, newPassphrase: string): Promise<CryptHeader> {
	const key = await unlockCryptHeader(header, oldPassphrase);
	try {
		return (await createCryptHeader(newPassphrase, header.size, { iterations: header.kdf.iterations, key })).header;
	} finally {
		key.fill(0);
	}
}
