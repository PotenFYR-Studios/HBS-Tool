import { readFileSync } from "node:fs";
import {
  createDecipheriv,
  createCipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from "node:crypto";

// Reading side of `agent/src/seal.rs`.
//
// AES-256-GCM rather than ChaCha20-Poly1305: Bun's bundled OpenSSL does not
// expose the latter through `node:crypto`, and the dashboard is the reader.
//
// The agent seals its snapshot to the dashboard's X25519 public key; the token
// travels inside the ciphertext, so a passive observer on a plain-HTTP hop sees
// neither the credential nor the inventory. `seal.test.ts` pins the shared test
// vector, which is what makes the two implementations safe to pair.

export const SEAL_ALG = "x25519-hkdf-sha256-aes256gcm";
const PROTOCOL = Buffer.from("hbs-agent/1", "utf8");
const KEY_LEN = 32;
const NONCE_LEN = 12;
const TAG_LEN = 16;

/** DER prefixes for a raw X25519 key: PKCS#8 (private) and SPKI (public). */
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

export type SealedEnvelope = {
  sealed: 1;
  alg: string;
  epk: string;
  nonce: string;
  ct: string;
};

export class SealError extends Error {}

export function isSealedEnvelope(value: unknown): value is SealedEnvelope {
  if (typeof value !== "object" || value === null) return false;
  return (value as { sealed?: unknown }).sealed === 1;
}

/** Accept base64, base64url (padded or not) or hex for a 32-byte key. */
export function parseSealKey(text: string): Buffer {
  const trimmed = text.trim();
  if (!trimmed) throw new SealError("seal key is empty");
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return Buffer.from(trimmed, "hex");
  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const raw = Buffer.from(normalized, "base64");
  if (raw.length !== KEY_LEN) throw new SealError(`seal key must be 32 bytes, got ${raw.length}`);
  return raw;
}

export function privateKeyObject(raw: Buffer) {
  if (raw.length !== KEY_LEN) throw new SealError("private key must be 32 bytes");
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: "der", type: "pkcs8" });
}

export function publicKeyObject(raw: Buffer) {
  if (raw.length !== KEY_LEN) throw new SealError("public key must be 32 bytes");
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" });
}

/** HKDF-SHA256(ikm=shared, salt=epk||recipient, info="hbs-agent/1"). */
export function deriveKey(shared: Buffer, ephemeralPublic: Buffer, recipientPublic: Buffer): Buffer {
  const salt = Buffer.concat([ephemeralPublic, recipientPublic]);
  return Buffer.from(hkdfSync("sha256", shared, salt, PROTOCOL, KEY_LEN));
}

export function b64url(value: Buffer): string {
  return value.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(value: string, field: string): Buffer {
  if (typeof value !== "string" || value.length === 0) throw new SealError(`envelope is missing ${field}`);
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const raw = Buffer.from(normalized, "base64");
  if (raw.length === 0) throw new SealError(`${field} is not base64url`);
  return raw;
}

/** Decrypt an envelope with the dashboard's raw 32-byte secret. */
export function openEnvelope(envelope: SealedEnvelope, secret: Buffer): Buffer {
  if (envelope.alg !== SEAL_ALG) throw new SealError(`unsupported algorithm ${envelope.alg}`);
  const ephemeral = fromB64url(envelope.epk, "epk");
  const nonce = fromB64url(envelope.nonce, "nonce");
  const ciphertext = fromB64url(envelope.ct, "ct");
  if (ephemeral.length !== KEY_LEN) throw new SealError("epk has the wrong length");
  if (nonce.length !== NONCE_LEN) throw new SealError("nonce has the wrong length");
  if (ciphertext.length < TAG_LEN + 1) throw new SealError("ct is too short");

  const privateKey = privateKeyObject(secret);
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const recipientPublic = Buffer.from(spki as Buffer).subarray(SPKI_PREFIX.length);
  const shared = diffieHellman({ privateKey, publicKey: publicKeyObject(ephemeral) });
  const key = deriveKey(shared, ephemeral, recipientPublic);

  const body = ciphertext.subarray(0, ciphertext.length - TAG_LEN);
  const tag = ciphertext.subarray(ciphertext.length - TAG_LEN);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  decipher.setAAD(PROTOCOL);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new SealError("envelope failed authentication");
  }
}

/** Seal to a dashboard public key. Used by tests and by a future responder. */
export function sealEnvelope(plaintext: Buffer, recipientPublicRaw: Buffer): SealedEnvelope {
  const { privateKey, publicKey } = generateKeyPairSync("x25519");
  const ephemeralPublic = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(SPKI_PREFIX.length));
  const shared = diffieHellman({ privateKey, publicKey: publicKeyObject(recipientPublicRaw) });
  const key = deriveKey(shared, ephemeralPublic, recipientPublicRaw);
  const nonce = randomBytes(NONCE_LEN);
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  cipher.setAAD(PROTOCOL);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { sealed: 1, alg: SEAL_ALG, epk: b64url(ephemeralPublic), nonce: b64url(nonce), ct: b64url(ct) };
}

export type SealKeypair = { secret: string; public: string };

/** One keypair per dashboard; `hbs-agent --seal-gen` prints the same shape. */
export function generateSealKeypair(): SealKeypair {
  const { privateKey, publicKey } = generateKeyPairSync("x25519");
  const secret = Buffer.from(privateKey.export({ format: "der", type: "pkcs8" }).subarray(PKCS8_PREFIX.length));
  const publicRaw = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(SPKI_PREFIX.length));
  return { secret: b64url(secret), public: b64url(publicRaw) };
}

let cachedKey: Buffer | null | undefined;

/**
 * The dashboard's secret from `HBS_SEAL_KEY` (inline) or `HBS_SEAL_KEY_FILE`.
 * Unset is not an error here: the caller decides (a sealed push without a key is
 * `503 SEAL_NOT_CONFIGURED`, a plain push keeps working).
 */
export function loadSealKey(env: Record<string, string | undefined> = process.env): Buffer | null {
  if (cachedKey !== undefined) return cachedKey;
  const inline = env.HBS_SEAL_KEY?.trim();
  const file = env.HBS_SEAL_KEY_FILE?.trim();
  let text: string | undefined = inline;
  if (!text && file) {
    try {
      text = readFileSync(file, "utf8");
    } catch {
      throw new SealError(`HBS_SEAL_KEY_FILE ${file} is unreadable`);
    }
  }
  cachedKey = text ? parseSealKey(text) : null;
  return cachedKey;
}

export function resetSealKeyCache(): void {
  cachedKey = undefined;
}
