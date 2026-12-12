import { processCompileQueueMessage } from "./compiler.js";
import { handleMcpRequest } from "./mcp.js";
import { readAndBurnSecretDrawer } from "./quarantine.js";
import { buildSandboxHeaders, handleSandboxAssetRequest } from "./sandbox.js";
import {
  generateCapabilityToken,
  hashPin,
  hashToken,
  rotateCapabilityToken,
  signR2PresignedPutUrl,
  verifyCapabilityToken,
  verifyTurnstileToken,
} from "./tokens.js";
import type { BagRecord, BrandKitManifest, CompileQueueMessage, Env, TokenType } from "./types.js";

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...(extraHeaders ?? {}),
    },
  });
}

function htmlResponse(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
    },
  });
}

/**
 * Creates a new DropBag in 1 click (zero signup) with split capability tokens:
 * - `drop_token` (client write/upload only)
 * - `kit_token` (read-only reusable Brand Kit + MCP endpoint)
 * - `owner_token` (agency control: 1-click rotation + 24h burn-after-read secret drawer)
 */
async function handleCreateBag(request: Request, env: Env): Promise<Response> {
  const payload = (await request.json().catch(() => ({}))) as {
    client_name?: string;
    agency_name?: string;
    pin?: string;
  };

  const clientName = (payload.client_name ?? "New Client").trim().slice(0, 120) || "New Client";
  const agencyName =
    (payload.agency_name ?? "Independent Studio").trim().slice(0, 120) || "Independent Studio";

  let pinHash: string | null = null;
  if (payload.pin) {
    try {
      pinHash = await hashPin(payload.pin);
    } catch (err) {
      return jsonResponse({ error: "invalid_pin", message: (err as Error).message }, 400);
    }
  }

  const bagId = `bag_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const now = new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO bags (id, client_name, agency_name, status, version, manifest_json, zip_r2_key, source_urls_json, notes_text, created_at, updated_at)
     VALUES (?, ?, ?, 'awaiting_drop', 0, NULL, NULL, '[]', '', ?, ?)`
  )
    .bind(bagId, clientName, agencyName, now, now)
    .run();

  const drop = generateCapabilityToken("drop_token");
  const kit = generateCapabilityToken("kit_token");
  const owner = generateCapabilityToken("owner_token");

  const tokenSpecs: Array<{ type: TokenType; token: string; prefix: string; pin: string | null }> = [
    { type: "drop_token", token: drop.token, prefix: drop.prefix, pin: pinHash },
    { type: "kit_token", token: kit.token, prefix: kit.prefix, pin: pinHash },
    { type: "owner_token", token: owner.token, prefix: owner.prefix, pin: null },
  ];

  for (const spec of tokenSpecs) {
    const tokenHash = await hashToken(spec.token);
    await env.DB.prepare(
      `INSERT INTO capability_tokens
        (id, bag_id, token_type, token_hash, token_prefix, pin_hash, rotated_at, revoked_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
    )
      .bind(crypto.randomUUID(), bagId, spec.type, tokenHash, spec.prefix, spec.pin, now)
      .run();
  }

  const origin = env.APP_ORIGIN.replace(/\/$/, "");
  return jsonResponse(
    {
      bag_id: bagId,
      client_name: clientName,
      agency_name: agencyName,
      pin_protected: Boolean(pinHash),
      tokens: {
        drop_token: drop.token,
        kit_token: kit.token,
        owner_token: owner.token,
      },
      urls: {
        client_dropzone: `${origin}/d/${drop.token}`,
        brand_kit_viewer: `${origin}/k/${kit.token}`,
        mcp_endpoint: `${origin}/mcp/${bagId}`,
      },
      claude_mcp_command: `claude mcp add --transport http dropbag-${bagId.slice(-6)} ${origin}/mcp/${bagId} --header "Authorization: Bearer ${kit.token}"`,
    },
    201
  );
}

/**
 * Issues a Turnstile-verified, bounded AWS SigV4 presigned R2 PUT URL for client uploads.
 */
async function handlePresignUpload(
  request: Request,
  dropToken: string,
  env: Env
): Promise<Response> {
  const pin = request.headers.get("X-DropBag-Pin");
  const auth = await verifyCapabilityToken(env.DB, dropToken, "drop_token", { pin });
  if (!auth.valid || !auth.record) {
    return jsonResponse({ error: auth.reason ?? "unauthorized" }, auth.reason === "wrong_scope" ? 403 : 401);
  }

  const body = (await request.json().catch(() => ({}))) as {
    filename?: string;
    content_type?: string;
    content_length?: number;
    turnstile_token?: string;
    upload_id?: string;
    part_number?: number;
  };

  if (env.TURNSTILE_SECRET_KEY) {
    const turnstile = await verifyTurnstileToken(
      body.turnstile_token ?? "",
      env.TURNSTILE_SECRET_KEY,
      request.headers.get("CF-Connecting-IP")
    );
    if (!turnstile.success) {
      return jsonResponse(
        { error: "turnstile_failed", codes: turnstile.error_codes },
        403
      );
    }
  }

  if (!body.filename || !body.content_length) {
    return jsonResponse({ error: "missing_params", message: "filename and content_length are required." }, 400);
  }

  if (!env.R2_ACCOUNT_ID || !env.R2_ACCESS_KEY_ID || !env.R2_SECRET_ACCESS_KEY) {
    return jsonResponse(
      { error: "r2_signing_not_configured", message: "R2 presign credentials are not configured." },
      503
    );
  }

  try {
    const presigned = await signR2PresignedPutUrl({
      accountId: env.R2_ACCOUNT_ID,
      bucketName: "dropbag-raw",
      accessKeyId: env.R2_ACCESS_KEY_ID,
      secretAccessKey: env.R2_SECRET_ACCESS_KEY,
      bagId: auth.record.bag_id,
      objectName: crypto.randomUUID() + "_" + body.filename,
      contentType: body.content_type || "application/octet-stream",
      contentLength: body.content_length,
      uploadId: body.upload_id,
      partNumber: body.part_number,
    });
    return jsonResponse(presigned, 200);
  } catch (err) {
    return jsonResponse({ error: "presign_rejected", message: (err as Error).message }, 400);
  }
}

/**
 * Accepts client submission (uploaded R2 keys, pasted URLs, notes, optional patch_gap_id)
 * and enqueues async compilation onto `COMPILE_QUEUE`.
 */
async function handleDropSubmit(
  request: Request,
  dropToken: string,
  env: Env
): Promise<Response> {
  const pin = request.headers.get("X-DropBag-Pin");
  const auth = await verifyCapabilityToken(env.DB, dropToken, "drop_token", { pin });
  if (!auth.valid || !auth.record) {
    return jsonResponse({ error: auth.reason ?? "unauthorized" }, auth.reason === "wrong_scope" ? 403 : 401);
  }

  const body = (await request.json().catch(() => ({}))) as {
    r2_keys?: string[];
    urls?: string[];
    notes_text?: string;
    patch_gap_id?: string;
    turnstile_token?: string;
  };

  if (env.TURNSTILE_SECRET_KEY) {
    const turnstile = await verifyTurnstileToken(
      body.turnstile_token ?? "",
      env.TURNSTILE_SECRET_KEY,
      request.headers.get("CF-Connecting-IP")
    );
    if (!turnstile.success) {
      return jsonResponse({ error: "turnstile_failed", codes: turnstile.error_codes }, 403);
    }
  }

  const bagId = auth.record.bag_id;
  // Ensure every r2_key strictly stays inside raw/{bagId}/
  const safeKeys = (body.r2_keys ?? []).filter((k) => k.startsWith(`raw/${bagId}/`));
  const urls = (body.urls ?? []).filter((u) => typeof u === "string" && u.trim().length > 0);
  const notesText = (body.notes_text ?? "").slice(0, 20_000);

  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE bags SET status = 'compiling', source_urls_json = ?, notes_text = ?, updated_at = ? WHERE id = ?`
  )
    .bind(JSON.stringify(urls), "", now, bagId)
    .run();

  const message: CompileQueueMessage = {
    bag_id: bagId,
    r2_keys: safeKeys,
    urls,
    notes_text: notesText,
    patch_gap_id: body.patch_gap_id,
    enqueued_at: now,
  };

  await env.COMPILE_QUEUE.send(message);

  return jsonResponse(
    {
      bag_id: bagId,
      status: "compiling",
      queued_files: safeKeys.length,
      queued_urls: urls.length,
      patch_gap_id: body.patch_gap_id ?? null,
    },
    202
  );
}

/**
 * Returns the compiled Brand Kit manifest for a valid `kit_token`.
 */
async function handleGetKitManifest(
  request: Request,
  kitToken: string,
  env: Env
): Promise<Response> {
  const pin = request.headers.get("X-DropBag-Pin") ?? new URL(request.url).searchParams.get("pin");
  const auth = await verifyCapabilityToken(env.DB, kitToken, "kit_token", { pin });
  if (!auth.valid || !auth.record) {
    return jsonResponse({ error: auth.reason ?? "unauthorized" }, auth.reason === "wrong_scope" ? 403 : 401);
  }

  const bag = await env.DB.prepare(
    `SELECT id, client_name, agency_name, status, version, manifest_json, zip_r2_key, updated_at
     FROM bags WHERE id = ? LIMIT 1`
  )
    .bind(auth.record.bag_id)
    .first<BagRecord>();

  if (!bag) {
    return jsonResponse({ error: "not_found" }, 404);
  }

  const manifest = bag.manifest_json ? (JSON.parse(bag.manifest_json) as BrandKitManifest) : null;
  return jsonResponse({
    bag_id: bag.id,
    status: bag.status,
    version: bag.version,
    manifest,
  });
}

/**
 * Streams the clean kebab-case compiled ZIP archive from DROPBAG_SANDBOX with strict attachment headers.
 */
async function handleGetKitZip(
  request: Request,
  kitToken: string,
  env: Env
): Promise<Response> {
  const pin = request.headers.get("X-DropBag-Pin") ?? new URL(request.url).searchParams.get("pin");
  const auth = await verifyCapabilityToken(env.DB, kitToken, "kit_token", { pin });
  if (!auth.valid || !auth.record) {
    return jsonResponse({ error: auth.reason ?? "unauthorized" }, auth.reason === "wrong_scope" ? 403 : 401);
  }

  const bag = await env.DB.prepare(
    `SELECT id, zip_r2_key FROM bags WHERE id = ? LIMIT 1`
  )
    .bind(auth.record.bag_id)
    .first<Pick<BagRecord, "id" | "zip_r2_key">>();

  if (!bag?.zip_r2_key) {
    return jsonResponse({ error: "zip_not_ready" }, 404);
  }

  const obj = await env.DROPBAG_SANDBOX.get(bag.zip_r2_key);
  if (!obj) {
    return jsonResponse({ error: "zip_missing" }, 404);
  }

  const filename = bag.zip_r2_key.split("/").pop() ?? `dropbag-${bag.id}.zip`;
  const headers = buildSandboxHeaders(filename, "application/zip", obj.size);
  return new Response(obj.body, { status: 200, headers });
}

/**
 * 1-click capability token rotation for the initiating agency (`owner_token` only).
 */
async function handleOwnerRotateToken(
  request: Request,
  ownerToken: string,
  env: Env
): Promise<Response> {
  const auth = await verifyCapabilityToken(env.DB, ownerToken, "owner_token");
  if (!auth.valid || !auth.record) {
    return jsonResponse({ error: auth.reason ?? "unauthorized" }, auth.reason === "wrong_scope" ? 403 : 401);
  }

  const body = (await request.json().catch(() => ({}))) as {
    target_type?: TokenType;
    pin?: string | null;
  };

  const targetType = body.target_type;
  if (targetType !== "drop_token" && targetType !== "kit_token" && targetType !== "owner_token") {
    return jsonResponse(
      { error: "invalid_target_type", message: "target_type must be drop_token, kit_token, or owner_token." },
      400
    );
  }

  const rotated = await rotateCapabilityToken(env.DB, auth.record.bag_id, targetType, body.pin);
  return jsonResponse({
    bag_id: auth.record.bag_id,
    rotated_type: targetType,
    new_token: rotated.token,
    prefix: rotated.prefix,
    rotated_at: rotated.rotated_at,
  });
}

/**
 * 24-hour burn-after-read secret drawer retrieval (`owner_token` ONLY).
 */
async function handleBurnSecretDrawer(
  ownerToken: string,
  env: Env
): Promise<Response> {
  const auth = await verifyCapabilityToken(env.DB, ownerToken, "owner_token");
  if (!auth.valid || !auth.record) {
    return jsonResponse(
      {
        error: auth.reason ?? "unauthorized",
        message: "Secret quarantine drawer requires a valid owner_token.",
      },
      auth.reason === "wrong_scope" ? 403 : 401
    );
  }

  const result = await readAndBurnSecretDrawer(env.DB, auth.record.bag_id, env.ENCRYPTION_KEY);
  return jsonResponse({
    bag_id: auth.record.bag_id,
    warning: "Secrets have been decrypted once and permanently burned from D1 storage.",
    ...result,
  });
}

/**
 * Stripe Checkout session creator for Pro ($29/mo) and Studio ($79/mo) upgrades.
 */
async function handleStripeCheckout(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as {
    plan?: "pro" | "studio";
    bag_id?: string;
  };

  const plan = body.plan === "studio" ? "studio" : "pro";
  const priceId = plan === "studio" ? env.STRIPE_PRICE_STUDIO : env.STRIPE_PRICE_PRO;
  const origin = env.APP_ORIGIN.replace(/\/$/, "");

  if (!env.STRIPE_SECRET_KEY) {
    return jsonResponse({
      mode: "preview",
      plan,
      monthly_usd: plan === "studio" ? 79 : 29,
      price_id: priceId,
      checkout_url: `${origin}/?checkout_preview=${plan}`,
      message: "Configure STRIPE_SECRET_KEY via `wrangler secret put` to enable live Stripe Checkout.",
    });
  }

  const params = new URLSearchParams();
  params.set("mode", "subscription");
  params.set("line_items[0][price]", priceId);
  params.set("line_items[0][quantity]", "1");
  params.set("success_url", `${origin}/?upgraded=${plan}&session_id={CHECKOUT_SESSION_ID}`);
  params.set("cancel_url", `${origin}/?checkout_cancelled=1`);
  if (body.bag_id) {
    params.set("client_reference_id", body.bag_id);
  }

  const stripeResp = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
  });

  if (!stripeResp.ok) {
    return jsonResponse({ error: "stripe_checkout_failed", status: stripeResp.status }, 502);
  }

  const session = (await stripeResp.json()) as { id: string; url: string };
  return jsonResponse({
    session_id: session.id,
    checkout_url: session.url,
    plan,
    monthly_usd: plan === "studio" ? 79 : 29,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // 1. Streamable HTTP MCP endpoint: /mcp/:bag_id
    const mcpMatch = path.match(/^\/mcp\/([^/]+)$/);
    if (mcpMatch) {
      return handleMcpRequest(request, mcpMatch[1], env);
    }

    // 2. Isolated sandbox asset route: /sandbox/:bag_id/*
    const sandboxMatch = path.match(/^\/sandbox\/([^/]+)\/(.+)$/);
    if (sandboxMatch) {
      return handleSandboxAssetRequest(request, sandboxMatch[1], sandboxMatch[2], env);
    }

    // 3. API routes
    if (path === "/api/bags" && request.method === "POST") {
      return handleCreateBag(request, env);
    }

    const presignMatch = path.match(/^\/api\/drop\/([^/]+)\/presign$/);
    if (presignMatch && request.method === "POST") {
      return handlePresignUpload(request, presignMatch[1], env);
    }

    const submitMatch = path.match(/^\/api\/drop\/([^/]+)\/submit$/);
    if (submitMatch && request.method === "POST") {
      return handleDropSubmit(request, submitMatch[1], env);
    }

    const kitManifestMatch = path.match(/^\/api\/kit\/([^/]+)\/manifest$/);
    if (kitManifestMatch && request.method === "GET") {
      return handleGetKitManifest(request, kitManifestMatch[1], env);
    }

    const kitZipMatch = path.match(/^\/api\/kit\/([^/]+)\/zip$/);
    if (kitZipMatch && request.method === "GET") {
      return handleGetKitZip(request, kitZipMatch[1], env);
    }

    const ownerRotateMatch = path.match(/^\/api\/owner\/([^/]+)\/rotate$/);
    if (ownerRotateMatch && request.method === "POST") {
      return handleOwnerRotateToken(request, ownerRotateMatch[1], env);
    }

    const ownerSecretsMatch = path.match(/^\/api\/owner\/([^/]+)\/secrets\/burn$/);
    if (ownerSecretsMatch && request.method === "POST") {
      return handleBurnSecretDrawer(ownerSecretsMatch[1], env);
    }

    if (path === "/api/billing/checkout" && request.method === "POST") {
      return handleStripeCheckout(request, env);
    }

    if (path === "/api/health" && request.method === "GET") {
      return jsonResponse({ status: "ok", service: "dropbag", timestamp: new Date().toISOString() });
    }

    if (request.method === "GET" && env.ASSETS) {
      if (path === "/" || /^\/[dk]\/[a-zA-Z0-9_-]+$/.test(path)) {
        const page = await env.ASSETS.fetch(new URL("/", url).href);
        if (!page.ok) return page;
        return htmlResponse(await page.text());
      }
      if (["/styles.css", "/app.js", "/folder.svg", "/sample.json"].includes(path)) {
        return env.ASSETS.fetch(request);
      }
    }
    if (path === "/api/intake-config" && request.method === "GET") {
      return jsonResponse({ siteKey: env.TURNSTILE_SECRET_KEY ? env.TURNSTILE_SITE_KEY : null });
    }
    return jsonResponse({ error: "not_found" }, 404);
  },

  async queue(batch: MessageBatch<CompileQueueMessage>, env: Env): Promise<void> {
    for (const msg of batch.messages) {
      try {
        await processCompileQueueMessage(msg.body, env);
        msg.ack();
      } catch {
        msg.retry();
      }
    }
  },
};
