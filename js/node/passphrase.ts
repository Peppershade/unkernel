// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Peppershade
// The passphrase of an encrypted disk (node/crypt-disk.ts), for the CLI:
// from a file (--passphrase-file, or UNKERNEL_PASSPHRASE_FILE, e.g. a
// Docker secret), from UNKERNEL_PASSPHRASE, or typed at a prompt on the
// terminal with no echo.

import { readFileSync } from "node:fs";

export interface PassphraseOptions {
	/** --passphrase-file. */
	file?: string;
	/** The prompt's text. */
	prompt: string;
	/** Ask twice (a new disk or passphrase) and require both to match. */
	confirm?: boolean;
	/** Ignore the file and environment (for a second, different passphrase). */
	promptOnly?: boolean;
	log?: (msg: string) => void;
}

/** The first line of a file, without its line ending (a trailing newline is not part of the passphrase). */
function fromFile(path: string): string {
	const text = readFileSync(path, "utf8");
	const line = text.split(/\r?\n/)[0] ?? "";
	if (!line) throw new Error(`passphrase file ${path} is empty`);
	return line;
}

/** Where a passphrase would come from without a prompt, if anywhere. */
export function passphraseSource(file?: string): string | undefined {
	if (file) return `file ${file}`;
	if (process.env.UNKERNEL_PASSPHRASE_FILE) return `file ${process.env.UNKERNEL_PASSPHRASE_FILE} (UNKERNEL_PASSPHRASE_FILE)`;
	if (process.env.UNKERNEL_PASSPHRASE) return "UNKERNEL_PASSPHRASE";
	return undefined;
}

export async function getPassphrase({ file, prompt, confirm = false, promptOnly = false, log }: PassphraseOptions): Promise<string> {
	if (!promptOnly) {
		const f = file ?? process.env.UNKERNEL_PASSPHRASE_FILE;
		if (f) return fromFile(f);
		const env = process.env.UNKERNEL_PASSPHRASE;
		if (env) {
			delete process.env.UNKERNEL_PASSPHRASE; // keep it out of child processes
			return env;
		}
	}
	if (!process.stdin.isTTY) {
		throw new Error("the disk is encrypted and stdin is not a terminal: pass --passphrase-file FILE, or set UNKERNEL_PASSPHRASE_FILE or UNKERNEL_PASSPHRASE (with Docker: run with -it, or mount a secret)");
	}
	for (;;) {
		const a = await readHidden(prompt);
		if (!a) { log?.("[host] the passphrase is empty, try again"); continue; }
		if (!confirm) return a;
		const b = await readHidden("Repeat the passphrase: ");
		if (a === b) return a;
		log?.("[host] the passphrases differ, try again");
	}
}

/** One line from the terminal, not echoed. Ctrl-C or Ctrl-D exits. */
export function readHidden(prompt: string): Promise<string> {
	const stdin = process.stdin;
	process.stderr.write(prompt);
	return new Promise((resolve) => {
		let line = "";
		const wasRaw = stdin.isRaw;
		stdin.setRawMode(true);
		stdin.resume();
		const onData = (d: Buffer) => {
			for (const ch of d.toString("utf8")) {
				if (ch === "\r" || ch === "\n") {
					done();
					resolve(line);
					return;
				}
				if (ch === "\x03" || (ch === "\x04" && !line)) {
					done();
					process.stderr.write("[host] cancelled\n");
					process.exit(130);
				}
				if (ch === "\x7f" || ch === "\b") line = line.slice(0, -1);
				else if (ch === "\x15") line = ""; // Ctrl-U
				else if (ch >= " ") line += ch;
			}
		};
		const done = () => {
			stdin.off("data", onData);
			stdin.setRawMode(wasRaw);
			stdin.pause();
			process.stderr.write("\n");
		};
		stdin.on("data", onData);
	});
}
