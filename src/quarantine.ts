import { toArrayBuffer } from "./tokens.js";
import type { QuarantinedSecretRecord } from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const SECRET_DRAWER_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

export interface DetectedSecret {
  id: string;
  secret_type: string;
  label: string;
  raw_value: string;
  source_file: string;
  redaction_placeholder: string;
  entropy_score: number;
}

export interface QuarantineScanResult {
  scrubbed_text: string;
  detected_secrets: DetectedSecret[];
}

export interface BurnedSecretItem {
  id: string;
  secret_type: string;
  label: string;
  source_file: string;
  redaction_placeholder: string;
  plaintext_value: string;
  entropy_score: number;
  created_at: string;
  expires_at: string;
}

/**
 * Computes Shannon entropy (bits per character) for secret detection.
 */
export function calculateShannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

interface SecretRule {
  secret_type: string;
  label: string;
  pattern: RegExp;
  captureGroup?: number;
  minEntropy?: number;
}

const SECRET_RULES: SecretRule[] = [
  {
    secret_type: "stripe_secret_key",
    label: "Stripe Secret / Restricted Key",
    pattern: /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g,
    captureGroup: 1,
  },
  {
    secret_type: "stripe_webhook_secret",
    label: "Stripe Webhook Secret",
    pattern: /\b(whsec_[A-Za-z0-9]{20,})\b/g,
    captureGroup: 1,
  },
  {
    secret_type: "aws_access_key_id",
    label: "AWS Access Key ID",
    pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    captureGroup: 1,
  },
  {
    secret_type: "aws_secret_access_key",
    label: "AWS Secret Access Key",
    pattern:
      /(?:aws_secret_access_key|aws_secret|secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{32,48})["']?/gi,
    captureGroup: 1,
    minEntropy: 3.8,
  },
  {
    secret_type: "shopify_access_token",
    label: "Shopify Admin / Storefront Token",
    pattern: /\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{24,64})\b/g,
    captureGroup: 1,
  },
  {
    secret_type: "bearer_token",
    label: "HTTP Bearer / JWT Token",
    pattern: /\bBearer\s+([A-Za-z0-9\-._~+/]{24,}=*)\b/g,
    captureGroup: 1,
    minEntropy: 3.6,
  },
  {
    secret_type: "cms_password",
    label: "Shopify / WordPress / Admin Password",
    pattern:
      /(?:shopify|wordpress|wp[-_ ]?admin|wp[-_ ]?pass|db_password|admin[-_ ]?password|store[-_ ]?password|login[-_ ]?password|pass(?:word)?)\s*[:=]\s*["']?([^\s"'`,;]{8,64})["']?/gi,
    captureGroup: 1,
    minEntropy: 2.5,
  },
  {
    secret_type: "high_entropy_credential",
    label: "High-Entropy API Key / Secret",
    pattern:
      /(?:api[-_ ]?key|secret[-_ ]?key|access[-_ ]?token|auth[-_ ]?token|private[-_ ]?key)\s*[:=]\s*["']?([A-Za-z0-9_\-+/=]{20,128})["']?/gi,
    captureGroup: 1,
    minEntropy: 4.0,
  },
];

/**
 * Deterministic regex + Shannon-entropy scanner that intercepts credentials
 * BEFORE any LLM or manifest compilation runs, scrubbing them from kit artifacts.
 */
export function scanAndQuarantineSecrets(
  text: string,
  sourceFile: string
): QuarantineScanResult {
  if (!text) {
    return { scrubbed_text: text, detected_secrets: [] };
  }

  let scrubbed = text;
  const detected: DetectedSecret[] = [];
  const seenValues = new Map<string, string>(); // raw_value -> placeholder

  for (const rule of SECRET_RULES) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    const matches = Array.from(scrubbed.matchAll(regex));

    for (const match of matches) {
      const groupIdx = rule.captureGroup ?? 0;
      const rawValue = match[groupIdx];
      if (!rawValue) continue;
      // Avoid double-redacting placeholders
      if (rawValue.startsWith("[REDACTED:")) continue;

      const entropy = calculateShannonEntropy(rawValue);
      if (rule.minEntropy !== undefined && entropy < rule.minEntropy) {
        continue;
      }

      let placeholder = seenValues.get(rawValue);
      if (!placeholder) {
        const secretId = `sec_${crypto.randomUUID().slice(0, 8)}`;
        placeholder = `[REDACTED:${rule.secret_type.toUpperCase()}:${secretId}]`;
        seenValues.set(rawValue, placeholder);
        detected.push({
          id: secretId,
          secret_type: rule.secret_type,
          label: rule.label,
          raw_value: rawValue,
          source_file: sourceFile,
          redaction_placeholder: placeholder,
          entropy_score: entropy,
        });
      }
    }

    // Apply scrubbing deterministically (longest values first to avoid partial overlap)
    const replacements = Array.from(seenValues.entries()).sort(
      (a, b) => b[0].length - a[0].length
    );
    for (const [rawValue, placeholder] of replacements) {
      if (scrubbed.includes(rawValue)) {
        scrubbed = scrubbed.split(rawValue).join(placeholder);
      }
    }
  }

  return {
    scrubbed_text: scrubbed,
    detected_secrets: detected,
  };
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importAesGcmKey(encryptionKeyB64: string): Promise<CryptoKey> {
  const raw = base64ToBytes(encryptionKeyB64);
  let keyBytes: Uint8Array;
  if (raw.length === 32) {
    keyBytes = raw;
  } else {
    // Derive a deterministic 256-bit key if a passphrase-length key was supplied
    const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(raw));
    keyBytes = new Uint8Array(digest);
  }
  return crypto.subtle.importKey("raw", toArrayBuffer(keyBytes), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function encryptSecret(
  plaintext: string,
  encryptionKeyB64: string
): Promise<{ ciphertext_b64: string; iv_b64: string }> {
  const key = await importAesGcmKey(encryptionKeyB64);
  const iv = new Uint8Array(12); // 96-bit IV for AES-256-GCM
  crypto.getRandomValues(iv);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext)
  );
  return {
    ciphertext_b64: bytesToBase64(new Uint8Array(ciphertext)),
    iv_b64: bytesToBase64(iv),
  };
}

export async function decryptSecret(
  ciphertextB64: string,
  ivB64: string,
  encryptionKeyB64: string
): Promise<string> {
  const key = await importAesGcmKey(encryptionKeyB64);
  const iv = base64ToBytes(ivB64);
  const ciphertext = base64ToBytes(ciphertextB64);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: toArrayBuffer(iv) }, key, toArrayBuffer(ciphertext));
  return decoder.decode(plaintext);
}

/**
 * Encrypts and persists intercepted secrets into the 24-hour burn-after-read drawer in D1.
 */
export async function storeQuarantinedSecrets(
  db: D1Database,
  bagId: string,
  secrets: DetectedSecret[],
  encryptionKeyB64: string,
  now: Date = new Date()
): Promise<number> {
  if (secrets.length === 0) return 0;

  const createdAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + SECRET_DRAWER_TTL_MS).toISOString();

  for (const secret of secrets) {
    const { ciphertext_b64, iv_b64 } = await encryptSecret(secret.raw_value, encryptionKeyB64);
    await db
      .prepare(
        `INSERT INTO quarantined_secrets
          (id, bag_id, secret_type, label, source_file, redaction_placeholder,
           ciphertext_b64, iv_b64, entropy_score, created_at, expires_at, burned_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
      )
      .bind(
        secret.id,
        bagId,
        secret.secret_type,
        secret.label,
        secret.source_file,
        secret.redaction_placeholder,
        ciphertext_b64,
        iv_b64,
        secret.entropy_score,
        createdAt,
        expiresAt
      )
      .run();
  }

  return secrets.length;
}

/**
 * Reads all active (non-expired, non-burned) secrets for a bag, decrypts them
 * for the initiating agency (`owner_token`), and immediately burns (wipes ciphertext
 * and sets burned_at) so they can never be read a second time.
 */
export async function readAndBurnSecretDrawer(
  db: D1Database,
  bagId: string,
  encryptionKeyB64: string,
  now: Date = new Date()
): Promise<{
  secrets: BurnedSecretItem[];
  burned_at: string;
  expired_purged: number;
}> {
  const nowIso = now.toISOString();

  // Purge any expired secrets first
  const purgeRes = await db
    .prepare(
      `UPDATE quarantined_secrets
       SET burned_at = ?, ciphertext_b64 = '', iv_b64 = ''
       WHERE bag_id = ? AND burned_at IS NULL AND expires_at <= ?`
    )
    .bind(nowIso, bagId, nowIso)
    .run();

  const expiredPurged = purgeRes.meta?.changes ?? 0;

  const rows = await db
    .prepare(
      `SELECT id, bag_id, secret_type, label, source_file, redaction_placeholder,
              ciphertext_b64, iv_b64, entropy_score, created_at, expires_at, burned_at
       FROM quarantined_secrets
       WHERE bag_id = ? AND burned_at IS NULL AND expires_at > ?
       ORDER BY created_at ASC`
    )
    .bind(bagId, nowIso)
    .all<QuarantinedSecretRecord>();

  const decrypted: BurnedSecretItem[] = [];
  for (const row of rows.results) {
    const plaintext_value = await decryptSecret(
      row.ciphertext_b64,
      row.iv_b64,
      encryptionKeyB64
    );
    decrypted.push({
      id: row.id,
      secret_type: row.secret_type,
      label: row.label,
      source_file: row.source_file,
      redaction_placeholder: row.redaction_placeholder,
      plaintext_value,
      entropy_score: row.entropy_score,
      created_at: row.created_at,
      expires_at: row.expires_at,
    });

    // Burn immediately after decrypting: overwrite ciphertext & IV and stamp burned_at
    await db
      .prepare(
        `UPDATE quarantined_secrets
         SET burned_at = ?, ciphertext_b64 = '', iv_b64 = ''
         WHERE id = ? AND bag_id = ?`
      )
      .bind(nowIso, row.id, bagId)
      .run();
  }

  return {
    secrets: decrypted,
    burned_at: nowIso,
    expired_purged: expiredPurged,
  };
}
