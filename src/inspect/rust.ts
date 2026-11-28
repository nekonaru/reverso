/** Rust build fingerprint heuristics from embedded runtime and panic strings. */
export interface RustInfo {
  detected: boolean;
  versionGuess: string | null;
  crateHints: string[];
}

const MAX_HINTS = 40;

export function parseRust(buf: Uint8Array): RustInfo {
  const text = new TextDecoder("utf8").decode(buf.subarray(0, Math.min(buf.length, 32 * 1024 * 1024)));
  const detected = /rust_begin_unwind|rustc[\\/]|library[\\/]std[\\/]src|core[\\/]src[\\/]panic/.test(text);
  const versionGuess = text.match(/rustc\s+(\d+\.\d+\.\d+)/)?.[1] ?? null;

  const crateHints = new Set<string>();
  for (const match of text.matchAll(/(?:[\\/](?:registry[\\/]src[\\/]|cargo[\\/]registry[\\/]src[\\/])([a-zA-Z0-9_-]+)-(\d+\.\d+\.\d+)[\\/])/g)) {
    if (crateHints.size < MAX_HINTS) crateHints.add(`${match[1]}@${match[2]}`);
  }
  for (const match of text.matchAll(/([a-zA-Z0-9_-]{3,60})[\\/]src[\\/]lib\.rs/g)) {
    if (crateHints.size < MAX_HINTS) crateHints.add(match[1]!);
  }

  return { detected, versionGuess, crateHints: [...crateHints] };
}
