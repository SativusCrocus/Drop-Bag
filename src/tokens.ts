import type { CapabilityTokenRecord, TokenType } from "./types.js";

const TOKEN_PREFIX_MAP: Record<TokenType, string> = {
  drop_token: "drp_",
  kit_token: "kit_",
  owner_token: "own_",
};

const encoder = new TextEncoder();

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out.buffer;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Generates a 128-bit (16-byte) cryptographically random capability token
 * with a scope-identifying prefix (`drp_`, `kit_`, or `own_`).
 */
export function generateCapabilityToken(type: TokenType): {
  token: string;
  prefix: string;
} {
  const randomBytes = new Uint8Array(16); // 128 bits of entropy
  crypto.getRandomValues(randomBytes);
  const token = `${TOKEN_PREFIX_MAP[type]}${toBase64Url(randomBytes)}`;
  return {
    token,
    prefix: token.slice(0, 10),
  };
}

export async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(token));
  return toHex(new Uint8Array(digest));
}

/**
 * Hashes an optional 4-digit numeric PIN using PBKDF2-SHA256 with a 128-bit random salt.
 */
export async function hashPin(pin: string): Promise<string> {
  if (!/^\d{4}$/.test(pin)) {
    throw new Error("PIN must be exactly 4 numeric digits.");
  }
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pin),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100_000,
      hash: "SHA-256",
    },
    baseKey,
    256
  );
  return `pbkdf2_sha256$100000$${toBase64Url(salt)}$${toBase64Url(new Uint8Array(derived))}`;
}

export async function verifyPin(pin: string, storedHash: string | null): Promise<boolean> {
  if (!storedHash) return true; // No PIN configured on this token
  if (!/^\d{4}$/.test(pin)) return false;

  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
  const iterations = Number(parts[1]);
  if (!Number.isFinite(iterations) || iterations < 10_000) return false;

  const salt = fromBase64Url(parts[2]);
  const expected = fromBase64Url(parts[3]);

  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pin),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    expected.length * 8
  );

  return constantTimeEqual(new Uint8Array(derived), expected);
}

export interface TokenVerificationResult {
  valid: boolean;
  reason?: "invalid_token" | "wrong_scope" | "bag_mismatch" | "pin_required" | "invalid_pin";
  record?: CapabilityTokenRecord;
}

/**
 * Verifies a capability token against D1, strictly enforcing token_type scope,
 * optional bag_id binding, revocation status, and optional 4-digit PIN.
 */
export async function verifyCapabilityToken(
  db: D1Database,
  rawToken: string,
  expectedType: TokenType,
  options?: { bagId?: string; pin?: string | null }
): Promise<TokenVerificationResult> {
  if (!rawToken || !rawToken.startsWith(TOKEN_PREFIX_MAP[expectedType])) {
    // Still check if it's a valid token of a *different* scope so we can return wrong_scope explicitly
    const isAnyKnownPrefix =
      rawToken.startsWith("drp_") || rawToken.startsWith("kit_") || rawToken.startsWith("own_");
    if (isAnyKnownPrefix) {
      return { valid: false, reason: "wrong_scope" };
    }
    return { valid: false, reason: "invalid_token" };
  }

  const tokenHash = await hashToken(rawToken);
  const record = await db
    .prepare(
      `SELECT id, bag_id, token_type, token_hash, token_prefix, pin_hash, rotated_at, revoked_at, created_at
       FROM capability_tokens
       WHERE token_hash = ? AND revoked_at IS NULL
       LIMIT 1`
    )
    .bind(tokenHash)
    .first<CapabilityTokenRecord>();

  if (!record) {
    return { valid: false, reason: "invalid_token" };
  }
  if (record.token_type !== expectedType) {
    return { valid: false, reason: "wrong_scope" };
  }
  if (options?.bagId && record.bag_id !== options.bagId) {
    return { valid: false, reason: "bag_mismatch" };
  }
  if (record.pin_hash) {
    if (!options?.pin) {
      return { valid: false, reason: "pin_required" };
    }
    const pinOk = await verifyPin(options.pin, record.pin_hash);
    if (!pinOk) {
      return { valid: false, reason: "invalid_pin" };
    }
  }

  return { valid: true, record };
}

/**
 * 1-click capability token rotation: revokes active tokens of the specified scope
 * for the bag and issues a fresh 128-bit cryptographic token.
 */
export async function rotateCapabilityToken(
  db: D1Database,
  bagId: string,
  targetType: TokenType,
  optionalPin?: string | null
): Promise<{ token: string; prefix: string; rotated_at: string }> {
  const now = new Date().toISOString();
  const { token, prefix } = generateCapabilityToken(targetType);
  const tokenHash = await hashToken(token);
  const pinHash = optionalPin ? await hashPin(optionalPin) : null;
  const newId = crypto.randomUUID();

  await db
    .prepare(
      `UPDATE capability_tokens
       SET revoked_at = ?, rotated_at = ?
       WHERE bag_id = ? AND token_type = ? AND revoked_at IS NULL`
    )
    .bind(now, now, bagId, targetType)
    .run();

  await db
    .prepare(
      `INSERT INTO capability_tokens
        (id, bag_id, token_type, token_hash, token_prefix, pin_hash, rotated_at, revoked_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`
    )
    .bind(newId, bagId, targetType, tokenHash, prefix, pinHash, now, now)
    .run();

  return { token, prefix, rotated_at: now };
}

export interface TurnstileVerificationResult {
  success: boolean;
  error_codes: string[];
  hostname?: string;
}

/**
 * Verifies a Cloudflare Turnstile challenge token before issuing presigned uploads
 * or accepting unauthenticated drop submissions.
 */
export async function verifyTurnstileToken(
  token: string,
  secretKey: string | undefined,
  remoteIp?: string | null,
  fetchImpl: typeof fetch = fetch
): Promise<TurnstileVerificationResult> {
  if (!secretKey) {
    return { success: false, error_codes: ["missing-turnstile-secret"] };
  }
  if (!token || token.trim().length < 8) {
    return { success: false, error_codes: ["missing-input-response"] };
  }

  const formData = new URLSearchParams();
  formData.set("secret", secretKey);
  formData.set("response", token);
  if (remoteIp) {
    formData.set("remoteip", remoteIp);
  }
  formData.set("idempotency_key", crypto.randomUUID());

  const response = await fetchImpl("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: formData.toString(),
  });

  if (!response.ok) {
    return { success: false, error_codes: [`http-${response.status}`] };
  }

  const payload = (await response.json()) as {
    success?: boolean;
    "error-codes"?: string[];
    hostname?: string;
  };

  return {
    success: Boolean(payload.success),
    error_codes: payload["error-codes"] ?? [],
    hostname: payload.hostname,
  };
}

export interface PresignedPutParams {
  accountId: string;
  bucketName: string;
  accessKeyId: string;
  secretAccessKey: string;
  bagId: string;
  objectName: string;
  contentType: string;
  contentLength: number;
  maxBytes?: number;
  expiresInSeconds?: number;
  uploadId?: string;
  partNumber?: number;
  now?: Date;
}

export interface PresignedPutResult {
  url: string;
  method: "PUT";
  key: string;
  expires_in: number;
  required_headers: Record<string, string>;
}

const DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MB bounded upload limit
const MAX_PRESIGN_TTL_SECONDS = 900; // 15 minutes max

async function hmacSha256(key: ArrayBuffer | Uint8Array, message: string): Promise<Uint8Array> {
  const rawKey = key instanceof Uint8Array ? toArrayBuffer(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(message));
  return new Uint8Array(sig);
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

/**
 * Generates an AWS Signature V4 presigned PUT URL (supports single PUT or multipart UploadPart)
 * for Cloudflare R2 with strict bounds on key prefix, file size, and expiration TTL.
 */
export async function signR2PresignedPutUrl(
  params: PresignedPutParams
): Promise<PresignedPutResult> {
  const maxBytes = params.maxBytes ?? DEFAULT_MAX_UPLOAD_BYTES;
  if (params.contentLength <= 0 || params.contentLength > maxBytes) {
    throw new Error(
      `Bounded upload size violation: contentLength (${params.contentLength}) must be between 1 and ${maxBytes} bytes.`
    );
  }

  const expiresIn = Math.min(
    Math.max(params.expiresInSeconds ?? 300, 60),
    MAX_PRESIGN_TTL_SECONDS
  );

  // Sanitize objectName to prevent path traversal outside raw/{bagId}/
  const safeName = params.objectName
    .replace(/\\/g, "/")
    .split("/")
    .filter((seg) => seg && seg !== "." && seg !== "..")
    .join("_")
    .replace(/[^a-zA-Z0-9._-]/g, "_");

  if (!safeName) {
    throw new Error("Invalid objectName for presigned upload.");
  }

  const key = `raw/${params.bagId}/${safeName}`;
  const host = `${params.accountId}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeRfc3986(params.bucketName)}/${key
    .split("/")
    .map(encodeRfc3986)
    .join("/")}`;

  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const region = "auto";
  const service = "s3";
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;

  const signedHeaders = "content-length;content-type;host";
  const queryEntries: [string, string][] = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", `${params.accessKeyId}/${credentialScope}`],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(expiresIn)],
    ["X-Amz-SignedHeaders", signedHeaders],
  ];

  if (params.uploadId && params.partNumber) {
    queryEntries.push(["partNumber", String(params.partNumber)]);
    queryEntries.push(["uploadId", params.uploadId]);
  }

  queryEntries.sort(([a], [b]) => a.localeCompare(b));
  const canonicalQueryString = queryEntries
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join("&");

  const canonicalHeaders =
    `content-length:${params.contentLength}\n` +
    `content-type:${params.contentType}\n` +
    `host:${host}\n`;

  const canonicalRequest = [
    "PUT",
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    "UNSIGNED-PAYLOAD",
  ].join("\n");

  const canonicalRequestHash = toHex(
    new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(canonicalRequest)))
  );

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    canonicalRequestHash,
  ].join("\n");

  const kDate = await hmacSha256(encoder.encode(`AWS4${params.secretAccessKey}`), dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = toHex(await hmacSha256(kSigning, stringToSign));

  const url = `https://${host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;

  return {
    url,
    method: "PUT",
    key,
    expires_in: expiresIn,
    required_headers: {
      "Content-Type": params.contentType,
      "Content-Length": String(params.contentLength),
    },
  };
}
