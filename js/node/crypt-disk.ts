// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// Encrypted disk images (Node): a data disk whose sectors are encrypted at
// rest, unlocked with a passphrase when the machine boots.
//
// Layout of an encrypted image file:
//
//   0 .. 4095      header (HEADER_SIZE)
//   4096 ..        the disk's sectors, each 512 bytes, AES-256-XTS
//
// Header (little-endian):
//
//   0   8   magic "UNKCRYPT"
//   8   4   format version (1)
//   12  4   flags (0)
//   16  8   the disk's size in bytes (plaintext, a multiple of 512)
//   24  4   scrypt log2(N)
//   28  4   scrypt r
//   32  4   scrypt p
//   36  32  scrypt salt
//   68  12  AES-256-GCM nonce of the key slot
//   80  16  AES-256-GCM tag of the key slot
//   96  64  the master key (the 512-bit XTS key), wrapped with AES-256-GCM
//           under the key scrypt derives from the passphrase; bytes 0..67 of
//           the header are its additional data, so a changed size or KDF
//           parameter fails the unlock
//   160 ..  zeros
//
// Sector n (byte offset 512 n of the disk) is encrypted with AES-256-XTS
// under the master key, tweak n as a 128-bit little-endian number (as
// dm-crypt's plain64). A sector stored as 512 zero bytes was never written
// and reads as zeros, so a new image stays sparse: the file shows which
// sectors were ever written, not what they hold. As with LUKS, XTS keeps
// data confidential but does not authenticate it: someone who can write the
// image file can corrupt sectors undetected, not read them.
//
// The passphrase never leaves the caller's thread: the master key (hex)
// does, in a FileDiskSpec's `encryptionKey`, for a kernel worker to open it.

import { createCipheriv, createDecipheriv, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import { readKwsparse } from "../core/kwsparse.ts";
import { FileDisk } from "./disk.ts";
import { readFd } from "./fd-read.ts";

export const CRYPT_MAGIC = "UNKCRYPT";
export const CRYPT_VERSION = 1;
/** Bytes before the first sector. */
export const HEADER_SIZE = 4096;
const SECTOR = 512;
const KEY_BYTES = 64; // AES-256-XTS: two 256-bit keys
/** scrypt cost: 2^17 x 128 x r bytes = 128 MiB with r = 8, about half a second. */
const DEFAULT_KDF = { logN: 17, r: 8, p: 1 };
const AAD_END = 68;

export class CryptError extends Error {
	override name = "CryptError";
}

export interface CryptHeader {
	version: number;
	size: number;
	logN: number;
	r: number;
	p: number;
	salt: Buffer;
	nonce: Buffer;
	tag: Buffer;
	wrapped: Buffer;
	/** The header bytes the key slot authenticates. */
	aad: Buffer;
}

/** Whether the first bytes of a file are an encrypted image's header. */
export function isEncryptedImage(path: string): boolean {
	let fd: number | undefined;
	try {
		fd = fs.openSync(path, "r");
		const b = Buffer.alloc(8);
		return fs.readSync(fd, b, 0, 8, 0) === 8 && b.toString("latin1") === CRYPT_MAGIC;
	} catch {
		return false;
	} finally {
		if (fd !== undefined) fs.closeSync(fd);
	}
}

export function parseHeader(buf: Uint8Array): CryptHeader {
	const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
	if (b.length < HEADER_SIZE || b.toString("latin1", 0, 8) !== CRYPT_MAGIC) throw new CryptError("not an encrypted unkernel disk (no UNKCRYPT header)");
	const version = b.readUInt32LE(8);
	if (version !== CRYPT_VERSION) throw new CryptError(`encrypted disk format ${version}, this build reads ${CRYPT_VERSION}`);
	const size = Number(b.readBigUInt64LE(16));
	const logN = b.readUInt32LE(24), r = b.readUInt32LE(28), p = b.readUInt32LE(32);
	if (!Number.isSafeInteger(size) || size % SECTOR || logN < 10 || logN > 24 || r < 1 || r > 64 || p < 1 || p > 16) throw new CryptError("corrupt encrypted disk header");
	return {
		version, size, logN, r, p,
		salt: Buffer.from(b.subarray(36, 68)),
		nonce: Buffer.from(b.subarray(68, 80)),
		tag: Buffer.from(b.subarray(80, 96)),
		wrapped: Buffer.from(b.subarray(96, 96 + KEY_BYTES)),
		aad: Buffer.from(b.subarray(0, AAD_END)),
	};
}

function deriveKek(passphrase: string, salt: Buffer, logN: number, r: number, p: number): Buffer {
	const N = 2 ** logN;
	return scryptSync(passphrase.normalize("NFKC"), salt, 32, { N, r, p, maxmem: 256 * r * N });
}

/** A new header for `size` bytes, its key slot holding `masterKey` under `passphrase`. */
export function makeHeader(size: number, masterKey: Uint8Array, passphrase: string, kdf = DEFAULT_KDF): Buffer {
	if (size % SECTOR) throw new CryptError(`disk size ${size} is not a multiple of ${SECTOR}`);
	if (masterKey.length !== KEY_BYTES) throw new CryptError("master key must be 64 bytes");
	const h = Buffer.alloc(HEADER_SIZE);
	h.write(CRYPT_MAGIC, 0, "latin1");
	h.writeUInt32LE(CRYPT_VERSION, 8);
	h.writeUInt32LE(0, 12);
	h.writeBigUInt64LE(BigInt(size), 16);
	h.writeUInt32LE(kdf.logN, 24);
	h.writeUInt32LE(kdf.r, 28);
	h.writeUInt32LE(kdf.p, 32);
	const salt = randomBytes(32);
	salt.copy(h, 36);
	const nonce = randomBytes(12);
	const kek = deriveKek(passphrase, salt, kdf.logN, kdf.r, kdf.p);
	const c = createCipheriv("aes-256-gcm", kek, nonce);
	c.setAAD(h.subarray(0, AAD_END));
	const wrapped = Buffer.concat([c.update(masterKey), c.final()]);
	nonce.copy(h, 68);
	c.getAuthTag().copy(h, 80);
	wrapped.copy(h, 96);
	kek.fill(0);
	return h;
}

/** The master key in `header`, or a CryptError for a wrong passphrase. */
export function unlockHeader(header: CryptHeader, passphrase: string): Buffer {
	const kek = deriveKek(passphrase, header.salt, header.logN, header.r, header.p);
	try {
		const d = createDecipheriv("aes-256-gcm", kek, header.nonce);
		d.setAAD(header.aad);
		d.setAuthTag(header.tag);
		return Buffer.concat([d.update(header.wrapped), d.final()]);
	} catch {
		throw new CryptError("wrong passphrase (or a damaged header)");
	} finally {
		kek.fill(0);
	}
}

function readHeader(fd: number): CryptHeader {
	const buf = Buffer.alloc(HEADER_SIZE);
	if (fs.readSync(fd, buf, 0, HEADER_SIZE, 0) !== HEADER_SIZE) throw new CryptError("not an encrypted unkernel disk (file shorter than its header)");
	return parseHeader(buf);
}

/** Read the header of an encrypted image file. */
export function readCryptHeader(path: string): CryptHeader {
	const fd = fs.openSync(path, "r");
	try {
		return readHeader(fd);
	} finally {
		fs.closeSync(fd);
	}
}

/** Unlock an encrypted image file: its master key, as hex (what FileDiskSpec.encryptionKey takes). */
export function unlockImage(path: string, passphrase: string): string {
	const key = unlockHeader(readCryptHeader(path), passphrase);
	const hex = key.toString("hex");
	key.fill(0);
	return hex;
}

const tweak = (sector: number): Buffer => {
	const t = Buffer.alloc(16);
	t.writeBigUInt64LE(BigInt(sector), 0);
	return t;
};

/** Encrypt or decrypt whole sectors of `buf` in place; `firstSector` is the disk sector of buf[0]. */
export function xtsSectors(key: Uint8Array, firstSector: number, buf: Uint8Array, encrypt: boolean): void {
	const make = encrypt ? createCipheriv : createDecipheriv;
	for (let o = 0, s = firstSector; o < buf.length; o += SECTOR, s++) {
		const sec = buf.subarray(o, o + SECTOR);
		if (!encrypt && isZero(sec)) continue; // never written: reads as zeros
		const c = make("aes-256-xts", key, tweak(s));
		const out = c.update(sec);
		c.final();
		sec.set(out);
	}
}

function isZero(b: Uint8Array): boolean {
	const w = b.byteOffset % 8 === 0 && b.length % 8 === 0 ? new BigUint64Array(b.buffer, b.byteOffset, b.length / 8) : b;
	for (let i = 0; i < w.length; i++) if (w[i]) return false;
	return true;
}

/** Views as one contiguous buffer (copied only when there are several). */
function gather(views: Uint8Array[]): Uint8Array {
	if (views.length === 1) return views[0]!;
	const out = new Uint8Array(views.reduce((n, v) => n + v.length, 0));
	let o = 0;
	for (const v of views) { out.set(v, o); o += v.length; }
	return out;
}

/**
 * An encrypted image file, read and written in place: a FileDisk whose
 * sectors are decrypted on read and encrypted on write, after the header.
 * No discard or write-zeroes (flags F_FLUSH only), so the guest never asks
 * for them. Snapshots work as for a FileDisk (the sidecar holds no key).
 */
export class EncryptedFileDisk extends FileDisk {
	#key: Buffer;

	/** `key`: the master key (hex or bytes), from unlockImage(). */
	constructor(path: string, key: string | Uint8Array, { readOnly = false }: { readOnly?: boolean } = {}) {
		super(path, { readOnly });
		this.#key = typeof key === "string" ? Buffer.from(key, "hex") : Buffer.from(key);
		try {
			if (this.#key.length !== KEY_BYTES) throw new CryptError("encryption key must be 64 bytes (128 hex digits)");
			const header = readHeader(this.fd);
			const fileSize = fs.fstatSync(this.fd).size;
			// Sparse: never-written sectors (and, read-only, those past the end) read as zeros.
			if (fileSize < HEADER_SIZE + header.size && !readOnly) fs.ftruncateSync(this.fd, HEADER_SIZE + header.size);
			this.size = header.size;
		} catch (e) {
			fs.closeSync(this.fd);
			throw e;
		}
	}

	override directRead(): undefined {
		return undefined; // other CPUs could not decrypt; they ask this thread
	}

	override snapshotState() {
		const s = super.snapshotState();
		return { ...s, identity: `crypt ${s.identity}` };
	}

	override read(off: number, views: Uint8Array[]): void {
		if (off % SECTOR) throw new Error(`encrypted disk: unaligned read at ${off}`);
		readFd(this.fd, HEADER_SIZE + off, views);
		const aligned = views.every((v) => v.length % SECTOR === 0);
		if (aligned) {
			let s = off / SECTOR;
			for (const v of views) { xtsSectors(this.#key, s, v, false); s += v.length / SECTOR; }
			return;
		}
		const buf = gather(views);
		if (buf.length % SECTOR) throw new Error(`encrypted disk: read of ${buf.length} bytes, not whole sectors`);
		xtsSectors(this.#key, off / SECTOR, buf, false);
		let o = 0;
		for (const v of views) { v.set(buf.subarray(o, o + v.length)); o += v.length; }
	}

	override write(off: number, views: Uint8Array[]): void {
		if (off % SECTOR) throw new Error(`encrypted disk: unaligned write at ${off}`);
		// Never encrypt in place: the views are the guest's own memory.
		const buf = new Uint8Array(views.reduce((n, v) => n + v.length, 0));
		let o = 0;
		for (const v of views) { buf.set(v, o); o += v.length; }
		if (buf.length % SECTOR) throw new Error(`encrypted disk: write of ${buf.length} bytes, not whole sectors`);
		xtsSectors(this.#key, off / SECTOR, buf, true);
		super.write(HEADER_SIZE + off, [buf]);
	}

	override close(): void {
		this.#key.fill(0);
		super.close();
	}
}

/** Write `data` (whole sectors, plaintext) at disk offset `off` of an open encrypted image. */
function writeEncrypted(fd: number, key: Uint8Array, off: number, data: Uint8Array): void {
	const buf = new Uint8Array(data);
	xtsSectors(key, off / SECTOR, buf, true);
	let done = 0;
	while (done < buf.length) done += fs.writeSync(fd, buf, done, buf.length - done, HEADER_SIZE + off + done);
}

/** Create `path` (fails if it exists) as an encrypted image: header, then `fill(fd, key)` writes its content. */
function createEncrypted(path: string, size: number, passphrase: string, fill: (fd: number, key: Buffer) => void, kdf = DEFAULT_KDF): void {
	const key = randomBytes(KEY_BYTES);
	const tmp = `${path}.tmp-${process.pid}`;
	const fd = fs.openSync(tmp, "wx", 0o600);
	try {
		const h = makeHeader(size, key, passphrase, kdf);
		fs.writeSync(fd, h, 0, h.length, 0);
		fs.ftruncateSync(fd, HEADER_SIZE + size);
		fill(fd, key);
		fs.fsyncSync(fd);
		fs.closeSync(fd);
	} catch (e) {
		try { fs.closeSync(fd); } catch {}
		fs.rmSync(tmp, { force: true });
		throw e;
	} finally {
		key.fill(0);
	}
	try {
		fs.linkSync(tmp, path); // fails if path exists: never replaces a disk
	} finally {
		fs.rmSync(tmp, { force: true });
	}
}

/**
 * Create an encrypted data disk from a kwsparse template (gzipped or not),
 * like createImageFromKwsparse(): sparse, and it fails if `path` exists.
 */
export async function createEncryptedImageFromKwsparse(path: string, bytes: Uint8Array | ArrayBuffer, passphrase: string, { size: wantSize, kdf }: { size?: number; kdf?: typeof DEFAULT_KDF } = {}): Promise<{ size: number; blocks: number }> {
	const img = await readKwsparse(bytes);
	const size = Math.max(img.size, wantSize ?? 0);
	createEncrypted(path, size, passphrase, (fd, key) => {
		img.indices.forEach((b, i) => writeEncrypted(fd, key, b * img.blockSize, img.block(i)));
	}, kdf);
	return { size, blocks: img.indices.length };
}

/** Encrypt an existing plain disk image into a new file `dst` (fails if it exists); all-zero blocks stay holes. */
export function encryptImage(src: string, dst: string, passphrase: string, { kdf }: { kdf?: typeof DEFAULT_KDF } = {}): { size: number } {
	const sfd = fs.openSync(src, "r");
	try {
		const size = Math.floor(fs.fstatSync(sfd).size / SECTOR) * SECTOR;
		createEncrypted(dst, size, passphrase, (fd, key) => {
			const chunk = Buffer.alloc(1 << 20);
			for (let off = 0; off < size; off += chunk.length) {
				const n = Math.min(chunk.length, size - off);
				const view = chunk.subarray(0, n);
				readFd(sfd, off, [view]);
				for (let b = 0; b < n; b += 4096) {
					const blk = view.subarray(b, Math.min(n, b + 4096));
					if (!isZero(blk)) writeEncrypted(fd, key, off + b, blk);
				}
			}
		}, kdf);
		return { size };
	} finally {
		fs.closeSync(sfd);
	}
}

/** Decrypt an encrypted image into a new plain file `dst` (fails if it exists). */
export function decryptImage(src: string, dst: string, passphrase: string): { size: number } {
	const key = Buffer.from(unlockImage(src, passphrase), "hex");
	const disk = new EncryptedFileDisk(src, key, { readOnly: true });
	const fd = fs.openSync(dst, "wx", 0o600);
	try {
		fs.ftruncateSync(fd, disk.size);
		const chunk = new Uint8Array(1 << 20);
		for (let off = 0; off < disk.size; off += chunk.length) {
			const view = chunk.subarray(0, Math.min(chunk.length, disk.size - off));
			disk.read(off, [view]);
			for (let b = 0; b < view.length; b += 4096) {
				const blk = view.subarray(b, Math.min(view.length, b + 4096));
				if (!isZero(blk)) fs.writeSync(fd, blk, 0, blk.length, off + b);
			}
		}
		fs.fsyncSync(fd);
		return { size: disk.size };
	} finally {
		fs.closeSync(fd);
		disk.close();
		key.fill(0);
	}
}

/** Replace the passphrase of an encrypted image (the data is not rewritten). */
export function changePassphrase(path: string, oldPassphrase: string, newPassphrase: string): void {
	const header = readCryptHeader(path);
	const key = unlockHeader(header, oldPassphrase);
	try {
		const h = makeHeader(header.size, key, newPassphrase, { logN: header.logN, r: header.r, p: header.p });
		const fd = fs.openSync(path, "r+");
		try {
			fs.writeSync(fd, h, 0, h.length, 0);
			fs.fsyncSync(fd);
		} finally {
			fs.closeSync(fd);
		}
	} finally {
		key.fill(0);
	}
}

/** Constant-time comparison, for a confirmed passphrase. */
export function samePassphrase(a: string, b: string): boolean {
	const x = Buffer.from(a), y = Buffer.from(b);
	return x.length === y.length && timingSafeEqual(x, y);
}
