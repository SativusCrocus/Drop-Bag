import { zipSync, unzipSync } from "fflate";
import { describe, expect, it, vi } from "vitest";
import {
  compileBagFromInputs,
  parseWebsiteHtml,
  reconcileTokensWithPrecedence,
  toKebabFilename,
} from "../src/compiler.js";
import worker from "../src/index.js";
import { handleMcpRequest } from "../src/mcp.js";
import {
  calculateShannonEntropy,
  readAndBurnSecretDrawer,
  scanAndQuarantineSecrets,
  storeQuarantinedSecrets,
} from "../src/quarantine.js";
import { handleSandboxAssetRequest } from "../src/sandbox.js";
import {
  generateCapabilityToken,
  hashPin,
  hashToken,
  rotateCapabilityToken,
  signR2PresignedPutUrl,
  verifyCapabilityToken,
  verifyPin,
  verifyTurnstileToken,
} from "../src/tokens.js";
import type {
  BagRecord,
  CapabilityTokenRecord,
  CompileQueueMessage,
  Env,
  QuarantinedSecretRecord,
} from "../src/types.js";

const encoder = new TextEncoder();
const TEST_ENCRYPTION_KEY = btoa("0123456789abcdef0123456789abcdef"); // 32 bytes

/**
 * Minimal in-memory D1 mock faithfully executing DropBag's 3 tables:
 * bags, capability_tokens, quarantined_secrets.
 */
class MockD1Database {
  bags = new Map<string, BagRecord>();
  tokens = new Map<string, CapabilityTokenRecord>();
  secrets = new Map<string, QuarantinedSecretRecord>();

  prepare(sql: string) {
    const db = this;
    const normalized = sql.replace(/\s+/g, " ").trim();
    let bound: unknown[] = [];

    const stmt = {
      bind(...args: unknown[]) {
        bound = args;
        return stmt;
      },
      async first<T = unknown>(): Promise<T | null> {
        if (normalized.startsWith("SELECT") && normalized.includes("FROM capability_tokens")) {
          const hash = String(bound[0]);
          for (const rec of db.tokens.values()) {
            if (rec.token_hash === hash && rec.revoked_at === null) {
              return { ...rec } as T;
            }
          }
          return null;
        }
        if (normalized.startsWith("SELECT") && normalized.includes("FROM bags")) {
          const id = String(bound[0]);
          const bag = db.bags.get(id);
          return bag ? ({ ...bag } as T) : null;
        }
        return null;
      },
      async all<T = unknown>(): Promise<{ results: T[] }> {
        if (normalized.startsWith("SELECT") && normalized.includes("FROM quarantined_secrets")) {
          const [bagId, nowIso] = bound as [string, string];
          const results = Array.from(db.secrets.values())
            .filter(
              (s) => s.bag_id === bagId && s.burned_at === null && s.expires_at > nowIso
            )
            .sort((a, b) => a.created_at.localeCompare(b.created_at))
            .map((s) => ({ ...s }) as T);
          return { results };
        }
        return { results: [] };
      },
      async run(): Promise<{ success: boolean; meta: { changes: number } }> {
        let changes = 0;

        if (normalized.startsWith("INSERT INTO bags")) {
          const [id, client_name, agency_name, created_at, updated_at] = bound as string[];
          db.bags.set(id, {
            id,
            client_name,
            agency_name,
            status: "awaiting_drop",
            version: 0,
            manifest_json: null,
            zip_r2_key: null,
            source_urls_json: "[]",
            notes_text: "",
            created_at,
            updated_at,
          });
          changes = 1;
        } else if (normalized.startsWith("UPDATE bags SET status = 'compiled'")) {
          const [version, manifest_json, zip_r2_key, updated_at, id] = bound as [
            number,
            string,
            string,
            string,
            string,
          ];
          const bag = db.bags.get(id);
          if (bag) {
            bag.status = "compiled";
            bag.version = version;
            bag.manifest_json = manifest_json;
            bag.zip_r2_key = zip_r2_key;
            bag.updated_at = updated_at;
            changes = 1;
          }
        } else if (normalized.startsWith("UPDATE bags SET status = 'compiling', source_urls_json")) {
          const [source_urls_json, notes_text, updated_at, id] = bound as string[];
          const bag = db.bags.get(id);
          if (bag) {
            bag.status = "compiling";
            bag.source_urls_json = source_urls_json;
            bag.notes_text = notes_text;
            bag.updated_at = updated_at;
            changes = 1;
          }
        } else if (normalized.startsWith("INSERT INTO capability_tokens")) {
          if (bound.length === 8) {
            // rotateCapabilityToken insert (includes rotated_at)
            const [id, bag_id, token_type, token_hash, token_prefix, pin_hash, rotated_at, created_at] =
              bound as [string, string, CapabilityTokenRecord["token_type"], string, string, string | null, string, string];
            db.tokens.set(id, {
              id,
              bag_id,
              token_type,
              token_hash,
              token_prefix,
              pin_hash,
              rotated_at,
              revoked_at: null,
              created_at,
            });
          } else {
            const [id, bag_id, token_type, token_hash, token_prefix, pin_hash, created_at] =
              bound as [string, string, CapabilityTokenRecord["token_type"], string, string, string | null, string];
            db.tokens.set(id, {
              id,
              bag_id,
              token_type,
              token_hash,
              token_prefix,
              pin_hash,
              rotated_at: null,
              revoked_at: null,
              created_at,
            });
          }
          changes = 1;
        } else if (normalized.startsWith("UPDATE capability_tokens SET revoked_at")) {
          const [revoked_at, rotated_at, bag_id, token_type] = bound as string[];
          for (const rec of db.tokens.values()) {
            if (rec.bag_id === bag_id && rec.token_type === token_type && rec.revoked_at === null) {
              rec.revoked_at = revoked_at;
              rec.rotated_at = rotated_at;
              changes += 1;
            }
          }
        } else if (normalized.startsWith("INSERT INTO quarantined_secrets")) {
          const [
            id,
            bag_id,
            secret_type,
            label,
            source_file,
            redaction_placeholder,
            ciphertext_b64,
            iv_b64,
            entropy_score,
            created_at,
            expires_at,
          ] = bound as [
            string,
            string,
            string,
            string,
            string,
            string,
            string,
            string,
            number,
            string,
            string,
          ];
          db.secrets.set(id, {
            id,
            bag_id,
            secret_type,
            label,
            source_file,
            redaction_placeholder,
            ciphertext_b64,
            iv_b64,
            entropy_score,
            created_at,
            expires_at,
            burned_at: null,
          });
          changes = 1;
        } else if (normalized.startsWith("UPDATE quarantined_secrets SET burned_at = ?, ciphertext_b64 = '', iv_b64 = '' WHERE bag_id = ?")) {
          const [burned_at, bag_id, nowIso] = bound as [string, string, string];
          for (const s of db.secrets.values()) {
            if (s.bag_id === bag_id && s.burned_at === null && s.expires_at <= nowIso) {
              s.burned_at = burned_at;
              s.ciphertext_b64 = "";
              s.iv_b64 = "";
              changes += 1;
            }
          }
        } else if (normalized.startsWith("UPDATE quarantined_secrets SET burned_at = ?, ciphertext_b64 = '', iv_b64 = '' WHERE id = ?")) {
          const [burned_at, id, bag_id] = bound as [string, string, string];
          const s = db.secrets.get(id);
          if (s && s.bag_id === bag_id) {
            s.burned_at = burned_at;
            s.ciphertext_b64 = "";
            s.iv_b64 = "";
            changes = 1;
          }
        }

        return { success: true, meta: { changes } };
      },
    };
    return stmt;
  }
}

class MockR2Bucket {
  objects = new Map<string, { body: Uint8Array; contentType: string }>();

  async put(
    key: string,
    value: Uint8Array | ArrayBuffer | string,
    opts?: { httpMetadata?: { contentType?: string } }
  ) {
    const bytes =
      value instanceof Uint8Array
        ? value
        : typeof value === "string"
          ? encoder.encode(value)
          : new Uint8Array(value);
    this.objects.set(key, {
      body: bytes,
      contentType: opts?.httpMetadata?.contentType ?? "application/octet-stream",
    });
  }

  async get(key: string) {
    const item = this.objects.get(key);
    if (!item) return null;
    return {
      key,
      size: item.body.length,
      httpMetadata: { contentType: item.contentType },
      body: item.body,
      async arrayBuffer() {
        return item.body.buffer.slice(item.body.byteOffset, item.body.byteOffset + item.body.byteLength);
      },
    };
  }
}

function createTestEnv(): {
  env: Env;
  db: MockD1Database;
  rawBucket: MockR2Bucket;
  sandboxBucket: MockR2Bucket;
  queued: CompileQueueMessage[];
} {
  const db = new MockD1Database();
  const rawBucket = new MockR2Bucket();
  const sandboxBucket = new MockR2Bucket();
  const queued: CompileQueueMessage[] = [];

  const env: Env = {
    DB: db as unknown as D1Database,
    DROPBAG_RAW: rawBucket as unknown as R2Bucket,
    DROPBAG_SANDBOX: sandboxBucket as unknown as R2Bucket,
    COMPILE_QUEUE: {
      async send(msg: CompileQueueMessage) {
        queued.push(msg);
      },
    } as unknown as Queue<CompileQueueMessage>,
    APP_ORIGIN: "https://dropbag.io",
    SANDBOX_ORIGIN: "https://sandbox.dropbag-assets.com",
    ALLOWED_MCP_HOSTS: "dropbag.io,mcp.dropbag.io",
    ALLOWED_MCP_ORIGINS: "https://dropbag.io,https://claude.ai",
    TURNSTILE_SITE_KEY: "1x00000000000000000000AA",
    ENCRYPTION_KEY: TEST_ENCRYPTION_KEY,
    STRIPE_PRICE_PRO: "price_pro_29",
    STRIPE_PRICE_STUDIO: "price_studio_79",
  };

  return { env, db, rawBucket, sandboxBucket, queued };
}

/**
 * Helper: builds a minimal valid PNG header with IHDR dimensions and pHYs DPI chunk.
 */
function buildSyntheticPng(width: number, height: number, dpi: number): Uint8Array {
  const ppm = Math.round(dpi / 0.0254);
  const bytes = new Uint8Array(8 + 25 + 21 + 12);
  // PNG signature
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const view = new DataView(bytes.buffer);
  // IHDR chunk (len 13)
  view.setUint32(8, 13, false);
  bytes.set([0x49, 0x48, 0x44, 0x52], 12);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  // pHYs chunk (len 9) at offset 33
  view.setUint32(33, 9, false);
  bytes.set([0x70, 0x48, 0x59, 0x73], 37);
  view.setUint32(41, ppm, false);
  view.setUint32(45, ppm, false);
  bytes[49] = 1; // meters
  // IEND chunk at offset 54
  view.setUint32(54, 0, false);
  bytes.set([0x49, 0x45, 0x4e, 0x44], 58);
  return bytes;
}

describe("DropBag Capability Tokens, PINs, Rotation, Turnstile & R2 Presigning", () => {
  it("enforces strict capability-token isolation across drop_token, kit_token, and owner_token", async () => {
    const { env } = createTestEnv();

    const createResp = await worker.fetch(
      new Request("https://dropbag.io/api/bags", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Kestrel Roasters",
          agency_name: "Northstar Studio",
          pin: "4829",
        }),
      }),
      env
    );

    expect(createResp.status).toBe(201);
    const created = (await createResp.json()) as {
      bag_id: string;
      tokens: { drop_token: string; kit_token: string; owner_token: string };
    };

    expect(created.tokens.drop_token.startsWith("drp_")).toBe(true);
    expect(created.tokens.kit_token.startsWith("kit_")).toBe(true);
    expect(created.tokens.owner_token.startsWith("own_")).toBe(true);
    // 128-bit base64url (22 chars) + 4-char prefix = 26 chars
    expect(created.tokens.drop_token.length).toBe(26);

    // Cross-scope rejection: drop_token cannot access kit_token scope
    const crossScope = await verifyCapabilityToken(
      env.DB,
      created.tokens.drop_token,
      "kit_token",
      { pin: "4829" }
    );
    expect(crossScope.valid).toBe(false);
    expect(crossScope.reason).toBe("wrong_scope");

    // PIN enforcement on kit_token
    const missingPin = await verifyCapabilityToken(env.DB, created.tokens.kit_token, "kit_token");
    expect(missingPin.valid).toBe(false);
    expect(missingPin.reason).toBe("pin_required");

    const wrongPin = await verifyCapabilityToken(env.DB, created.tokens.kit_token, "kit_token", {
      pin: "0000",
    });
    expect(wrongPin.valid).toBe(false);
    expect(wrongPin.reason).toBe("invalid_pin");

    const okPin = await verifyCapabilityToken(env.DB, created.tokens.kit_token, "kit_token", {
      pin: "4829",
    });
    expect(okPin.valid).toBe(true);

    // 1-click rotation revokes old kit_token and activates new kit_token
    const rotated = await rotateCapabilityToken(env.DB, created.bag_id, "kit_token", null);
    expect(rotated.token.startsWith("kit_")).toBe(true);
    expect(rotated.token).not.toBe(created.tokens.kit_token);

    const oldCheck = await verifyCapabilityToken(env.DB, created.tokens.kit_token, "kit_token", {
      pin: "4829",
    });
    expect(oldCheck.valid).toBe(false);

    const newCheck = await verifyCapabilityToken(env.DB, rotated.token, "kit_token");
    expect(newCheck.valid).toBe(true);
  });

  it("verifies 4-digit PIN hashing, Turnstile siteverify, and bounded SigV4 R2 presigned PUT URLs", async () => {
    const pinHash = await hashPin("7391");
    expect(await verifyPin("7391", pinHash)).toBe(true);
    expect(await verifyPin("7392", pinHash)).toBe(false);
    await expect(hashPin("abc")).rejects.toThrow(/4 numeric digits/);

    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ success: true, hostname: "dropbag.io" }), { status: 200 });
    const turnstile = await verifyTurnstileToken("cf-turnstile-token-12345", "secret-key", "1.2.3.4", mockFetch);
    expect(turnstile.success).toBe(true);

    const signed = await signR2PresignedPutUrl({
      accountId: "acct12345",
      bucketName: "dropbag-raw",
      accessKeyId: "AKIA_R2_TEST",
      secretAccessKey: "super-secret-r2-key",
      bagId: "bag_abc123",
      objectName: "../../sneaky/Brand Logo.zip",
      contentType: "application/zip",
      contentLength: 1024 * 500,
      uploadId: "mpu_999",
      partNumber: 1,
      now: new Date("2026-12-12T18:00:00Z"),
    });

    expect(signed.key).toBe("raw/bag_abc123/sneaky_Brand_Logo.zip");
    expect(signed.url).toContain("X-Amz-Algorithm=AWS4-HMAC-SHA256");
    expect(signed.url).toContain("partNumber=1");
    expect(signed.url).toContain("uploadId=mpu_999");
    expect(signed.url).toContain("X-Amz-Signature=");

    // Reject oversized uploads above maxBytes bound
    await expect(
      signR2PresignedPutUrl({
        accountId: "acct12345",
        bucketName: "dropbag-raw",
        accessKeyId: "AKIA_R2_TEST",
        secretAccessKey: "super-secret-r2-key",
        bagId: "bag_abc123",
        objectName: "huge.zip",
        contentType: "application/zip",
        contentLength: 500 * 1024 * 1024,
        maxBytes: 100 * 1024 * 1024,
      })
    ).rejects.toThrow(/Bounded upload size violation/);
  });
});

describe("DropBag Secret Quarantine Scrubbing & 24h Burn-After-Read Drawer", () => {
  it("intercepts Shopify, WordPress, Stripe, AWS, and Bearer secrets and burns after single agency read", async () => {
    const { env } = createTestEnv();
    const bagId = "bag_secret_test";
    const now = new Date("2026-12-12T18:00:00Z");

    // Generate synthetic scanner inputs locally. Never use provider credentials.
    const hex = Array.from({length: 32}, (_, i) => (i % 16).toString(16)).join("");
    const stripe = "sk_test_" + hex + "SyntheticFixture";
    const examples = [
      "shpat_" + hex,
      "example-password-" + hex.slice(0, 8),
      stripe,
      "AKIA" + hex.slice(0, 16).toUpperCase(),
      "mock." + hex + ".fixture",
    ];
    const labels = ["Shopify Admin Token:", "WordPress wp_admin:", "Stripe key:", "AWS Key:", "API Header: Bearer"];
    const messyClientDump = examples.map((value, i) => labels[i] + " " + value).join("\n");

    expect(calculateShannonEntropy(stripe)).toBeGreaterThan(4.0);
    const scan = scanAndQuarantineSecrets(messyClientDump, "onboarding-notes.txt");
    expect(scan.detected_secrets.length).toBeGreaterThanOrEqual(5);
    for (const example of examples) expect(scan.scrubbed_text).not.toContain(example);
    expect(scan.scrubbed_text).toContain("[REDACTED:");

    // Store encrypted in D1 drawer
    const storedCount = await storeQuarantinedSecrets(
      env.DB,
      bagId,
      scan.detected_secrets,
      TEST_ENCRYPTION_KEY,
      now
    );
    expect(storedCount).toBe(scan.detected_secrets.length);

    // First agency read decrypts all secrets and burns them
    const firstRead = await readAndBurnSecretDrawer(
      env.DB,
      bagId,
      TEST_ENCRYPTION_KEY,
      new Date(now.getTime() + 60_000)
    );
    expect(firstRead.secrets.length).toBe(scan.detected_secrets.length);
    expect(firstRead.secrets.some((s) => s.plaintext_value === stripe)).toBe(true);
    expect(firstRead.secrets.some((s) => s.plaintext_value.startsWith("shpat_"))).toBe(true);

    // Second read returns 0 secrets (burned after read!)
    const secondRead = await readAndBurnSecretDrawer(
      env.DB,
      bagId,
      TEST_ENCRYPTION_KEY,
      new Date(now.getTime() + 120_000)
    );
    expect(secondRead.secrets.length).toBe(0);

    // Verify 24-hour TTL expiration
    await storeQuarantinedSecrets(env.DB, "bag_expired", scan.detected_secrets.slice(0, 1), TEST_ENCRYPTION_KEY, now);
    const after25Hours = await readAndBurnSecretDrawer(
      env.DB,
      "bag_expired",
      TEST_ENCRYPTION_KEY,
      new Date(now.getTime() + 25 * 60 * 60 * 1000)
    );
    expect(after25Hours.secrets.length).toBe(0);
    expect(after25Hours.expired_purged).toBe(1);
  });
});

describe("DropBag 4-Stage Compiler, Deterministic Precedence & v1 -> v2 Gap Patching", () => {
  it("enforces deterministic source-pointer precedence (PDF > SVG > CSS > Raster)", () => {
    const reconciled = reconcileTokensWithPrecedence([
      {
        role: "primary",
        name: "Brand primary",
        value: "#3B2219",
        source_type: "website_css",
        source_pointer: "https://kestrelroasters.com#css-color-1",
      },
      {
        role: "primary",
        name: "Brand primary",
        value: "#311B12",
        source_type: "vector_svg",
        source_pointer: "/01-logos-vector/kestrel-mark.svg#color-1",
      },
      {
        role: "primary",
        name: "Brand primary",
        value: "#2C1810",
        source_type: "brand_guidelines_pdf",
        source_pointer: "/03-brand-docs/kestrel-brand-guide.pdf#color-1",
      },
    ]);

    expect(reconciled).toHaveLength(1);
    expect(reconciled[0].value).toBe("#2C1810");
    expect(reconciled[0].source_type).toBe("brand_guidelines_pdf");
    expect(reconciled[0].overridden_sources).toHaveLength(2);
    expect(reconciled[0].overridden_sources[0].source_type).toBe("vector_svg");
    expect(reconciled[0].overridden_sources[1].source_type).toBe("website_css");
  });

  it("unpacks nested ZIPs, SHA-256 deduplicates, normalizes kebab-case, and patches v1 -> v2 without redoing prior assets", async () => {
    const { env } = createTestEnv();

    // Create a low-res PNG logo (400x400 @ 72dpi) and duplicate it inside a nested ZIP
    const lowResPng = buildSyntheticPng(400, 400, 72);
    const innerZip = zipSync({
      "Client Chaos/Logo_Square FINAL.png": lowResPng,
      "__MACOSX/._Logo_Square.png": encoder.encode("junk"),
    });
    const outerZip = zipSync({
      "nested_assets.zip": innerZip,
      "duplicate_logo.png": lowResPng, // exact SHA-256 duplicate
      "Kestrel Brand Guide 2026.pdf": encoder.encode(
        "%PDF-1.4\n/BaseFont /Fraunces-Bold\n/BaseFont /PlusJakartaSans-Regular\nPrimary #2C1810 Secondary #C89B6E\n"
      ),
    });

    const mockHtmlFetch: typeof fetch = async () =>
      new Response(
        `<html><head><title>Kestrel Roasters</title>
         <style>:root { --brand-primary: #3B2219; --brand-surface: #FAF6F1; } body { font-family: 'Inter', sans-serif; }</style>
         </head><body><h1>Small-Batch Single-Origin Coffee</h1></body></html>`,
        { status: 200, headers: { "Content-Type": "text/html" } }
      );

    // Compile v1 (missing vector SVG -> triggers critical gap-vector-logo with patch_url)
    const v1 = await compileBagFromInputs({
      bagId: "bag_kestrel_v1",
      clientName: "Kestrel Roasters",
      agencyName: "Northstar Studio",
      rawFiles: [{ name: "messy_client_dump.zip", bytes: outerZip }],
      urls: ["https://kestrelroasters.com"],
      notesText: "Goal: launch new Shopify Plus storefront. wp_pass: SuperSecretWP!99",
      env,
      db: env.DB,
      sandboxBucket: env.DROPBAG_SANDBOX,
      fetchImpl: mockHtmlFetch,
    });

    expect(v1.manifest.version).toBe(1);
    expect(v1.manifest.deduplicated_count).toBe(1);
    expect(v1.quarantinedSecrets.length).toBe(1);
    expect(JSON.stringify(v1.manifest)).not.toContain("SuperSecretWP!99");

    // Verify kebab-case normalization across folders
    expect(toKebabFilename("Logo_Square FINAL.png")).toBe("logo-square-final.png");
    const pathsV1 = v1.manifest.assets.filter((a) => !a.duplicate_of).map((a) => a.normalized_path);
    expect(pathsV1).toContain("/02-logos-raster/logo-square-final.png");
    expect(pathsV1).toContain("/03-brand-docs/kestrel-brand-guide-2026.pdf");

    // Verify PDF (#2C1810) won over Website CSS (#3B2219) for primary color
    const primaryColor = v1.manifest.brand_tokens.colors.find((c) => c.role === "primary");
    expect(primaryColor?.value).toBe("#2C1810");
    expect(primaryColor?.source_type).toBe("brand_guidelines_pdf");

    // Verify critical vector gap was detected with targeted 1-click patch_url
    const vectorGap = v1.manifest.gaps.find((g) => g.id === "gap-vector-logo");
    expect(vectorGap).toBeDefined();
    expect(vectorGap?.resolved).toBe(false);
    expect(vectorGap?.patch_url).toContain("?patch=gap-vector-logo");
    expect(vectorGap?.patch_url).not.toContain("/d/");

    // Verify clean ZIP contains manifest.json and normalized paths
    const unzippedV1 = unzipSync(v1.zipBytes);
    expect(unzippedV1["manifest.json"]).toBeDefined();
    expect(unzippedV1["03-brand-docs/kestrel-brand-guide-2026.pdf"]).toBeDefined();

    // Now patch v1 -> v2 by uploading ONLY the missing SVG logo
    const svgLogo = encoder.encode(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 180"><rect fill="#311B12"/><text font-family="Fraunces">Kestrel</text></svg>`
    );

    const v2 = await compileBagFromInputs({
      bagId: "bag_kestrel_v1",
      clientName: "Kestrel Roasters",
      agencyName: "Northstar Studio",
      rawFiles: [{ name: "Kestrel_Primary_Mark.svg", bytes: svgLogo }],
      urls: [],
      notesText: "",
      previousManifest: v1.manifest,
      previousFiles: v1.normalizedFiles,
      patchGapId: "gap-vector-logo",
      env,
      db: env.DB,
      sandboxBucket: env.DROPBAG_SANDBOX,
      fetchImpl: mockHtmlFetch,
    });

    expect(v2.manifest.version).toBe(2);
    const pathsV2 = v2.manifest.assets.filter((a) => !a.duplicate_of).map((a) => a.normalized_path);
    // Preserved v1 assets AND added new v2 SVG
    expect(pathsV2).toContain("/03-brand-docs/kestrel-brand-guide-2026.pdf");
    expect(pathsV2).toContain("/01-logos-vector/kestrel-primary-mark.svg");

    // Gap is now marked resolved!
    const patchedGap = v2.manifest.gaps.find((g) => g.id === "gap-vector-logo");
    expect(patchedGap?.resolved).toBe(true);

    // Deterministic precedence STILL preserves PDF (#2C1810) over newly added SVG (#311B12)
    const primaryV2 = v2.manifest.brand_tokens.colors.find((c) => c.role === "primary");
    expect(primaryV2?.value).toBe("#2C1810");
    expect(primaryV2?.overridden_sources.some((o) => o.value === "#311B12")).toBe(true);

    // Website HTML parser sanity check
    const parsed = parseWebsiteHtml(
      "https://example.com",
      `<title>Demo</title><meta property="og:image" content="/og.png" /><h1>Hero</h1><style>:root{--accent:#ff0055;}</style>`
    );
    expect(parsed.hex_colors).toContain("#FF0055");
    expect(parsed.og_image).toBe("https://example.com/og.png");
  });
});

describe("DropBag Sandbox Headers & Streamable HTTP MCP Endpoint", () => {
  it("enforces Content-Disposition: attachment and strict sandbox CSP on untrusted SVG/HTML uploads", async () => {
    const { env, sandboxBucket } = createTestEnv();
    const bagId = "bag_sandbox_01";
    const kit = generateCapabilityToken("kit_token");
    const drop = generateCapabilityToken("drop_token");
    const now = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO capability_tokens (id, bag_id, token_type, token_hash, token_prefix, pin_hash, rotated_at, revoked_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
    )
      .bind(crypto.randomUUID(), bagId, "kit_token", await hashToken(kit.token), kit.prefix, null, now)
      .run();

    await env.DB.prepare(
      `INSERT INTO capability_tokens (id, bag_id, token_type, token_hash, token_prefix, pin_hash, rotated_at, revoked_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
    )
      .bind(crypto.randomUUID(), bagId, "drop_token", await hashToken(drop.token), drop.prefix, null, now)
      .run();

    // Put an untrusted SVG containing a <script> XSS attempt into sandbox R2
    await env.DROPBAG_SANDBOX.put(
      `sandbox/${bagId}/assets/01-logos-vector/evil.svg`,
      encoder.encode(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
      { httpMetadata: { contentType: "image/svg+xml" } }
    );

    // drop_token must be rejected with 403
    const dropResp = await handleSandboxAssetRequest(
      new Request(`https://sandbox.dropbag-assets.com/sandbox/${bagId}/01-logos-vector/evil.svg?token=${drop.token}`),
      bagId,
      "01-logos-vector/evil.svg",
      env
    );
    expect(dropResp.status).toBe(403);

    // kit_token succeeds with strict attachment + sandbox CSP headers
    const kitResp = await handleSandboxAssetRequest(
      new Request(`https://sandbox.dropbag-assets.com/sandbox/${bagId}/01-logos-vector/evil.svg`, {
        headers: { Authorization: `Bearer ${kit.token}` },
      }),
      bagId,
      "01-logos-vector/evil.svg",
      env
    );
    expect(kitResp.status).toBe(200);
    expect(kitResp.headers.get("Content-Disposition")).toBe('attachment; filename="evil.svg"');
    expect(kitResp.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    expect(kitResp.headers.get("Content-Security-Policy")).toContain("sandbox");
    expect(kitResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(kitResp.headers.get("X-Frame-Options")).toBe("DENY");
    expect(kitResp.headers.get("Cache-Control")).toContain("no-store");

    // A relative asset name is always looked up under the verified bag's assets.
    const getAsset = vi.spyOn(sandboxBucket, "get");
    try {
      const relativeName = "02-documents/guide.pdf";
      const req = new Request("https://sandbox.dropbag-assets.com/", {
        method: "HEAD",
        headers: { Authorization: `Bearer ${kit.token}` },
      });
      const response = await handleSandboxAssetRequest(req, bagId, relativeName, env);
      expect(response.status).toBe(404);
      expect(getAsset).toHaveBeenCalledExactlyOnceWith(`sandbox/${bagId}/assets/${relativeName}`);

      getAsset.mockClear();
      const missingAuth = await handleSandboxAssetRequest(
        new Request("https://sandbox.dropbag-assets.com/"), bagId, relativeName, env
      );
      expect(missingAuth.status).toBe(401);
      expect(getAsset).not.toHaveBeenCalled();
    } finally {
      getAsset.mockRestore();
    }
  });

  it("enforces Host/Origin 403 validation, scoped kit_token auth, and readOnlyHint MCP tools", async () => {
    const { env } = createTestEnv();

    // Create a bag via Worker endpoint
    const createResp = await worker.fetch(
      new Request("https://dropbag.io/api/bags", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "Kestrel Roasters" }),
      }),
      env
    );
    const created = (await createResp.json()) as {
      bag_id: string;
      tokens: { drop_token: string; kit_token: string; owner_token: string };
    };

    // Compile a real manifest and save it to D1
    const svgBytes = encoder.encode(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 60"><rect fill="#2C1810"/></svg>`
    );
    const compiled = await compileBagFromInputs({
      bagId: created.bag_id,
      clientName: "Kestrel Roasters",
      agencyName: "Independent Studio",
      rawFiles: [{ name: "Kestrel_Logo.svg", bytes: svgBytes }],
      urls: [],
      notesText: "Goal: launch new DTC specialty coffee storefront.",
      env,
      db: env.DB,
      sandboxBucket: env.DROPBAG_SANDBOX,
    });

    await env.DB.prepare(
      `UPDATE bags SET status = 'compiled', version = ?, manifest_json = ?, zip_r2_key = ?, updated_at = ? WHERE id = ?`
    )
      .bind(
        compiled.manifest.version,
        JSON.stringify(compiled.manifest),
        compiled.manifest.zip_r2_key,
        new Date().toISOString(),
        created.bag_id
      )
      .run();

    // 1. Forbidden Host header -> 403
    const badHostResp = await handleMcpRequest(
      new Request(`https://dropbag.io/mcp/${created.bag_id}`, {
        method: "POST",
        headers: {
          Host: "evil.attacker.com",
          Authorization: `Bearer ${created.tokens.kit_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      created.bag_id,
      env
    );
    expect(badHostResp.status).toBe(403);

    // 2. Forbidden Origin header -> 403
    const badOriginResp = await handleMcpRequest(
      new Request(`https://dropbag.io/mcp/${created.bag_id}`, {
        method: "POST",
        headers: {
          Host: "dropbag.io",
          Origin: "https://phishing-site.evil",
          Authorization: `Bearer ${created.tokens.kit_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      created.bag_id,
      env
    );
    expect(badOriginResp.status).toBe(403);

    // 3. Wrong token scope (owner_token on MCP) -> 403
    const wrongScopeResp = await handleMcpRequest(
      new Request(`https://dropbag.io/mcp/${created.bag_id}`, {
        method: "POST",
        headers: {
          Host: "dropbag.io",
          Origin: "https://claude.ai",
          Authorization: `Bearer ${created.tokens.owner_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      created.bag_id,
      env
    );
    expect(wrongScopeResp.status).toBe(403);

    // 4. tools/list returns all 4 readOnlyHint: true tools
    const listResp = await handleMcpRequest(
      new Request(`https://dropbag.io/mcp/${created.bag_id}`, {
        method: "POST",
        headers: {
          Host: "dropbag.io",
          Origin: "https://claude.ai",
          Authorization: `Bearer ${created.tokens.kit_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      }),
      created.bag_id,
      env
    );
    expect(listResp.status).toBe(200);
    const listJson = (await listResp.json()) as {
      result: { tools: Array<{ name: string; annotations: { readOnlyHint: boolean } }> };
    };
    expect(listJson.result.tools.map((t) => t.name)).toEqual([
      "get_brand_tokens",
      "get_project_brief",
      "list_verified_assets",
      "get_asset_url",
    ]);
    expect(listJson.result.tools.every((t) => t.annotations.readOnlyHint === true)).toBe(true);

    // 5. Call get_brand_tokens, get_project_brief, list_verified_assets, get_asset_url
    const callTool = async (name: string, args: Record<string, unknown> = {}) => {
      const resp = await handleMcpRequest(
        new Request(`https://dropbag.io/mcp/${created.bag_id}`, {
          method: "POST",
          headers: {
            Host: "dropbag.io",
            Origin: "https://claude.ai",
            Authorization: `Bearer ${created.tokens.kit_token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: name,
            method: "tools/call",
            params: { name, arguments: args },
          }),
        }),
        created.bag_id,
        env
      );
      return (await resp.json()) as {
        result: { isError: boolean; structuredContent: Record<string, unknown> };
      };
    };

    const tokensRes = await callTool("get_brand_tokens");
    expect(tokensRes.result.isError).toBe(false);
    expect((tokensRes.result.structuredContent.colors as Array<{ value: string }>)[0].value).toBe(
      "#2C1810"
    );

    const briefRes = await callTool("get_project_brief");
    expect(briefRes.result.isError).toBe(false);
    expect((briefRes.result.structuredContent.project_brief as { client_name: string }).client_name).toBe(
      "Kestrel Roasters"
    );

    const assetsRes = await callTool("list_verified_assets", { vectors_only: true });
    expect(assetsRes.result.isError).toBe(false);
    expect(assetsRes.result.structuredContent.total_verified).toBe(1);

    const urlRes = await callTool("get_asset_url", {
      normalized_path: "/01-logos-vector/kestrel-logo.svg",
    });
    expect(urlRes.result.isError).toBe(false);
    expect(String(urlRes.result.structuredContent.download_url)).toContain(
      "https://sandbox.dropbag-assets.com/sandbox/"
    );
    expect(urlRes.result.structuredContent.content_disposition).toBe("attachment");
  });
});
