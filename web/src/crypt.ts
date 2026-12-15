// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// The encrypted data disk (?crypt=1, Settings, Storage): a disk of its own,
// the store CRYPT_STORE (in OPFS or IndexedDB, as the plain one), whose
// sectors the kernel worker encrypts with AES-256-XTS (js/core/crypt.ts,
// DataDiskSpec.encryptionKey). Its header (the master key wrapped under the
// passphrase, PBKDF2-SHA256) is kept here, in IndexedDB kwcrypt-meta: the
// page reads it before the boot, asks for the passphrase in the passphrase
// dialog (components/Overlays.tsx PassphraseDialog), unwraps the key and
// hands it to the worker in the disk's spec. The passphrase never leaves
// this page; the key stays in memory, in the page and the worker, for the
// session. The plain data disk is untouched and comes back with ?crypt=0.

import { CryptError, createCryptHeader, rewrapCryptHeader, unlockCryptHeader, type CryptHeader } from "./sdk.ts";

/** The encrypted disk's store name (DataDiskSpec.name). */
export const CRYPT_STORE = "kwcrypt";
const DB = "kwcrypt-meta", OS = "headers";

function db(): Promise<IDBDatabase> {
	return new Promise((resolve, reject) => {
		const r = indexedDB.open(DB, 1);
		r.onupgradeneeded = () => r.result.createObjectStore(OS);
		r.onsuccess = () => resolve(r.result);
		r.onerror = () => reject(r.error);
	});
}

async function tx<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
	const d = await db();
	try {
		return await new Promise<T | undefined>((resolve, reject) => {
			const t = d.transaction(OS, mode);
			const req = run(t.objectStore(OS));
			t.oncomplete = () => resolve(req ? req.result : undefined);
			t.onerror = t.onabort = () => reject(t.error);
		});
	} finally {
		d.close();
	}
}

export const loadHeader = (): Promise<CryptHeader | undefined> => tx<CryptHeader>("readonly", (s) => s.get(CRYPT_STORE));
export const saveHeader = (h: CryptHeader): Promise<unknown> => tx("readwrite", (s) => void s.put(h, CRYPT_STORE));
export const deleteHeader = (): Promise<unknown> => tx("readwrite", (s) => void s.delete(CRYPT_STORE));

/** What the passphrase dialog asks: a new passphrase (twice) or the existing one. */
export interface PassphraseAsk {
	mode: "create" | "unlock";
	/** Why it is asked again ("Wrong passphrase"). */
	error?: string;
}

/**
 * The encrypted disk's key (hex), from its passphrase: unlocked with the
 * saved header, or a new key and header when there is none (`onCreate`
 * first, to clear a store left without its header: its key is gone). null:
 * the user chose to boot without /data.
 */
export async function dataDiskKey({ ask, size, onCreate, log }: {
	ask: (q: PassphraseAsk) => Promise<string | null>;
	size: number;
	onCreate: () => Promise<void>;
	log: (m: string) => void;
}): Promise<string | null> {
	const header = await loadHeader();
	if (!header) {
		const pass = await ask({ mode: "create" });
		if (pass === null) return null;
		await onCreate();
		const t0 = performance.now();
		const { header: h, key } = await createCryptHeader(pass, size);
		await saveHeader(h);
		log(`[host] data disk: new encryption key, its header saved (${(performance.now() - t0).toFixed(0)} ms)`);
		return hex(key);
	}
	for (let error: string | undefined; ;) {
		const pass = await ask({ mode: "unlock", error });
		if (pass === null) return null;
		const t0 = performance.now();
		try {
			const key = await unlockCryptHeader(header, pass);
			log(`[host] data disk: unlocked (${(performance.now() - t0).toFixed(0)} ms)`);
			return hex(key);
		} catch (e) {
			if (!(e instanceof CryptError)) throw e;
			error = "Wrong passphrase. Try again.";
			log("[host] data disk: wrong passphrase");
		}
	}
}

/** Change the passphrase: the header only, the disk is not rewritten. */
export async function changePassphrase(oldPass: string, newPass: string): Promise<void> {
	const header = await loadHeader();
	if (!header) throw new Error("there is no encrypted data disk");
	await saveHeader(await rewrapCryptHeader(header, oldPass, newPass));
}

function hex(key: Uint8Array): string {
	const s = Array.from(key, (x) => x.toString(16).padStart(2, "0")).join("");
	key.fill(0);
	return s;
}
