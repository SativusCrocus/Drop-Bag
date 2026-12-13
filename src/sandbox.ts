import { verifyCapabilityToken } from "./tokens.js";
import type { Env } from "./types.js";

/**
 * Strict sandbox response headers ensuring untrusted client uploads
 * (such as `.svg`, `.html`, or `.pdf`) can NEVER execute JavaScript/XSS
 * or render inline on the main DropBag origin.
 */
export function buildSandboxHeaders(
  filename: string,
  contentType: string,
  sizeBytes?: number
): Headers {
  const safeFilename = filename.replace(/[^a-zA-Z0-9._-]/g, "_") || "download.bin";
  const headers = new Headers();
  headers.set("Content-Type", contentType || "application/octet-stream");
  headers.set("Content-Disposition", `attachment; filename="${safeFilename}"`);
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; sandbox; script-src 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
  );
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Resource-Policy", "cross-origin");
  headers.set("Cache-Control", "private, no-store, no-transform");
  if (sizeBytes !== undefined) {
    headers.set("Content-Length", String(sizeBytes));
  }
  return headers;
}

/**
 * Serves an isolated compiled asset or clean ZIP from `DROPBAG_SANDBOX` R2 bucket.
 * Requires a valid `kit_token` or `owner_token` scoped to `bagId`.
 */
export async function handleSandboxAssetRequest(
  request: Request,
  bagId: string,
  assetRelPath: string,
  env: Env
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  // Prevent path traversal
  const cleanedPath = assetRelPath.replace(/^\/+/, "");
  if (
    !cleanedPath ||
    cleanedPath.split("/").some((part) => !part || part === "." || part === "..") ||
    cleanedPath.includes("\\") ||
    cleanedPath.includes("\0")
  ) {
    return new Response("Invalid asset path", { status: 400 });
  }

  // Authenticate via Authorization Bearer or ?token= query parameter
  const url = new URL(request.url);
  const authHeader = request.headers.get("Authorization") ?? "";
  const bearerMatch = authHeader.match(/^Bearer\s+(\S+)$/i);
  const rawToken = bearerMatch?.[1] ?? url.searchParams.get("token") ?? "";
  const pin = request.headers.get("X-DropBag-Pin") ?? url.searchParams.get("pin");

  if (!rawToken) {
    return new Response("Unauthorized: missing kit_token or owner_token", { status: 401 });
  }

  // Allow kit_token or owner_token (never drop_token)
  const kitCheck = await verifyCapabilityToken(env.DB, rawToken, "kit_token", { bagId, pin });
  const ownerCheck = kitCheck.valid
    ? kitCheck
    : await verifyCapabilityToken(env.DB, rawToken, "owner_token", { bagId, pin });

  if (!ownerCheck.valid || !ownerCheck.record || ownerCheck.record.bag_id !== bagId) {
    const status =
      ownerCheck.reason === "wrong_scope" || ownerCheck.reason === "bag_mismatch" ? 403 : 401;
    return new Response(`Forbidden: ${ownerCheck.reason ?? "invalid_token"}`, { status });
  }

  // Asset routes only accept relative names under the authenticated bag.
  // ZIP downloads use the separate authenticated kit route.
  const r2Key = `sandbox/${ownerCheck.record.bag_id}/assets/${cleanedPath}`;

  const obj = await env.DROPBAG_SANDBOX.get(r2Key);
  if (!obj) {
    return new Response("Asset not found", { status: 404 });
  }

  const filename = cleanedPath.split("/").pop() ?? "asset.bin";
  const contentType = obj.httpMetadata?.contentType ?? "application/octet-stream";
  const headers = buildSandboxHeaders(filename, contentType, obj.size);

  if (request.method === "HEAD") {
    return new Response(null, { status: 200, headers });
  }

  return new Response(obj.body, { status: 200, headers });
}
