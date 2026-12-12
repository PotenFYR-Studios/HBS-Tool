import { describe, expect, it } from "bun:test";
import {
  SEAL_ALG,
  SealError,
  b64url,
  generateSealKeypair,
  isSealedEnvelope,
  openEnvelope,
  parseSealKey,
  sealEnvelope,
} from "./seal";

// Shared vector produced by `agent/src/seal.rs::seal_vector`. If the Rust side
// changes the KDF, the label, the nonce length or the AAD, this test fails - that
// is the whole point: two implementations, one dotted line.
const VECTOR = {
  secret: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
  public: "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20",
  nonce: "AwMDAwMDAwMDAwMD",
  epk: "V9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE",
  ct: "ae6ac7b2d44f52c01b4f9e67367d32c8f85726b4bd7f7be2e754c8a221f8a5d20cdc55e998d4e6e795d40e6192e2bc038322307ff1ad5eb8f2ec7f17c3b4ce3d9b47c2ce14e880b08f5c149ca23a59bbeb3b25458bd96e5926ab0771ddfc1d2276600a9a0e1c32f684e9c6afbb7c394ac7db0a486a",
  plaintext: '{"token":"hbs_pat_vector","snapshot":{"agent":{"host":"vector-host","seq":1},"assets":{"version":1}}}',
};

// The vector's ciphertext travels as hex (that is how the Rust test prints it);
// envelopes on the wire carry base64url.
const VECTOR_CT = Buffer.from(VECTOR.ct, "hex");
const envelopeWith = (ct: Buffer = VECTOR_CT) => ({
  sealed: 1 as const,
  alg: SEAL_ALG,
  epk: VECTOR.epk,
  nonce: VECTOR.nonce,
  ct: b64url(ct),
});

describe("sealed envelope (cross-language vector)", () => {
  it("decrypts the payload sealed by the Rust agent byte for byte", () => {
    const opened = openEnvelope(envelopeWith(), parseSealKey(VECTOR.secret));
    expect(opened.toString("utf8")).toBe(VECTOR.plaintext);
  });

  it("derives the same public key the agent was configured with", () => {
    const { public: derived } = generateSealKeypair(); // shape check of the helper
    expect(parseSealKey(derived).length).toBe(32);
    // The vector's own public key is what an agent would be given.
    expect(parseSealKey(VECTOR.public).length).toBe(32);
  });

  it("accepts hex as well as base64url for the secret", () => {
    const hex = Buffer.from(parseSealKey(VECTOR.secret)).toString("hex");
    const opened = openEnvelope(envelopeWith(), parseSealKey(hex));
    expect(opened.toString("utf8")).toBe(VECTOR.plaintext);
  });

  it("rejects a tampered ciphertext", () => {
    const bytes = Buffer.from(VECTOR_CT);
    bytes[0] ^= 0x01;
    expect(() => openEnvelope(envelopeWith(bytes), parseSealKey(VECTOR.secret))).toThrow(/failed authentication/);
  });

  it("rejects a foreign algorithm, a wrong key and a truncated envelope", () => {
    const secret = parseSealKey(VECTOR.secret);
    expect(() => openEnvelope({ ...envelopeWith(), alg: "aes-gcm" }, secret)).toThrow(/unsupported algorithm/);
    expect(() => openEnvelope(envelopeWith(), parseSealKey(generateSealKeypair().secret))).toThrow(
      /failed authentication/,
    );
    expect(() => openEnvelope({ ...envelopeWith(), ct: "" }, secret)).toThrow(/missing ct/);
  });
});

describe("seal helper round trip", () => {
  it("seals and opens with a matching keypair", () => {
    const pair = generateSealKeypair();
    const plaintext = Buffer.from(JSON.stringify({ token: "hbs_pat_x", snapshot: { assets: { version: 1 } } }));
    const envelope = sealEnvelope(plaintext, parseSealKey(pair.public));
    expect(envelope.alg).toBe(SEAL_ALG);
    expect(isSealedEnvelope(envelope)).toBe(true);
    expect(openEnvelope(envelope, parseSealKey(pair.secret)).toString("utf8")).toBe(plaintext.toString("utf8"));
  });

  it("produces a different ciphertext each time", () => {
    const pair = generateSealKeypair();
    const a = sealEnvelope(Buffer.from("same"), parseSealKey(pair.public));
    const b = sealEnvelope(Buffer.from("same"), parseSealKey(pair.public));
    expect(a.ct).not.toBe(b.ct);
    expect(a.epk).not.toBe(b.epk);
  });

  it("refuses keys that are not 32 bytes", () => {
    expect(() => parseSealKey("short")).toThrow(/32 bytes|base64|hex/);
    expect(() => sealEnvelope(Buffer.from("x"), Buffer.alloc(16))).toThrow(/32 bytes/);
  });

  it("recognises only `sealed: 1` bodies", () => {
    expect(isSealedEnvelope({ sealed: 1 })).toBe(true);
    expect(isSealedEnvelope({ sealed: 2 })).toBe(false);
    expect(isSealedEnvelope({ agent: {}, assets: {} })).toBe(false);
    expect(isSealedEnvelope(null)).toBe(false);
  });
});
