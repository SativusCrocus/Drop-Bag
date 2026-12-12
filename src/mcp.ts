import { verifyCapabilityToken } from "./tokens.js";
import type { BagRecord, BrandKitManifest, Env } from "./types.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "get_brand_tokens",
    description:
      "Returns reconciled brand color tokens, typography, and deterministic source-pointer precedence for this client Brand Kit.",
    annotations: {
      title: "Get Brand Tokens",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        include_overrides: {
          type: "boolean",
          description: "Include lower-precedence overridden source values (default: true).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "get_project_brief",
    description:
      "Returns the scrubbed project brief, client objectives, deliverables, website headlines, and voice transcript summary (secrets redacted).",
    annotations: {
      title: "Get Project Brief",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "list_verified_assets",
    description:
      "Lists deduplicated, kebab-case normalized brand assets with vector/raster status, pixel dimensions, DPI, and SHA-256 checksums.",
    annotations: {
      title: "List Verified Assets",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        category: {
          type: "string",
          enum: [
            "01-logos-vector",
            "02-logos-raster",
            "03-brand-docs",
            "04-media",
            "05-brief-and-transcript",
          ],
          description: "Optional folder category filter.",
        },
        vectors_only: {
          type: "boolean",
          description: "When true, returns only vector assets (SVG/EPS/AI/PDF).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "get_asset_url",
    description:
      "Returns an isolated sandbox download URL (enforcing Content-Disposition: attachment and sandbox CSP) for a verified normalized asset path.",
    annotations: {
      title: "Get Isolated Asset URL",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        normalized_path: {
          type: "string",
          description: "Exact normalized_path from list_verified_assets (e.g. /01-logos-vector/kestrel-mark.svg).",
        },
      },
      required: ["normalized_path"],
      additionalProperties: false,
    },
  },
] as const;

function jsonRpcOk(id: string | number | null | undefined, result: unknown): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: id ?? null,
      result,
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      },
    }
  );
}

function jsonRpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
  status = 200
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code, message },
    }),
    {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      },
    }
  );
}

function parseCsvAllowlist(raw: string | undefined): Set<string> {
  return new Set(
    (raw ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
}

/**
 * Validates Host and Origin headers per MCP Streamable HTTP security guidance
 * to prevent DNS rebinding and cross-site request forgery. Returns 403 on mismatch.
 */
export function validateMcpHostAndOrigin(
  request: Request,
  env: Pick<Env, "ALLOWED_MCP_HOSTS" | "ALLOWED_MCP_ORIGINS">
): { ok: true } | { ok: false; reason: string } {
  const allowedHosts = parseCsvAllowlist(env.ALLOWED_MCP_HOSTS);
  const allowedOrigins = parseCsvAllowlist(env.ALLOWED_MCP_ORIGINS);

  const hostHeader = (request.headers.get("Host") ?? new URL(request.url).host).toLowerCase();
  if (!hostHeader || (allowedHosts.size > 0 && !allowedHosts.has(hostHeader))) {
    return { ok: false, reason: `Forbidden Host header: ${hostHeader || "missing"}` };
  }

  const originHeader = request.headers.get("Origin");
  if (originHeader) {
    const normalizedOrigin = originHeader.toLowerCase();
    if (allowedOrigins.size > 0 && !allowedOrigins.has(normalizedOrigin)) {
      return { ok: false, reason: `Forbidden Origin header: ${originHeader}` };
    }
  }

  return { ok: true };
}

/**
 * Stateless Streamable HTTP MCP Server handler at `/mcp/:bag_id`.
 */
export async function handleMcpRequest(
  request: Request,
  bagId: string,
  env: Env
): Promise<Response> {
  // 1. Strict Host & Origin validation -> 403 on mismatch
  const hostOriginCheck = validateMcpHostAndOrigin(request, env);
  if (!hostOriginCheck.ok) {
    return new Response(
      JSON.stringify({
        error: "forbidden",
        message: hostOriginCheck.reason,
      }),
      {
        status: 403,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      }
    );
  }

  // 2. Scoped `kit_token` Bearer auth (strictly rejects drop_token / owner_token / wrong bag)
  const authHeader = request.headers.get("Authorization") ?? "";
  const bearerMatch = authHeader.match(/^Bearer\s+(\S+)$/i);
  if (!bearerMatch) {
    return new Response(
      JSON.stringify({
        error: "unauthorized",
        message: "Missing Authorization: Bearer <kit_token> header.",
      }),
      {
        status: 401,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "WWW-Authenticate": 'Bearer realm="DropBag MCP", error="invalid_token"',
        },
      }
    );
  }

  const rawKitToken = bearerMatch[1];
  const pinHeader = request.headers.get("X-DropBag-Pin");
  const tokenCheck = await verifyCapabilityToken(env.DB, rawKitToken, "kit_token", {
    bagId,
    pin: pinHeader,
  });

  if (!tokenCheck.valid) {
    const status =
      tokenCheck.reason === "wrong_scope" || tokenCheck.reason === "bag_mismatch" ? 403 : 401;
    return new Response(
      JSON.stringify({
        error: tokenCheck.reason ?? "unauthorized",
        message: `MCP access requires a valid kit_token scoped to bag ${bagId}.`,
      }),
      {
        status,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      }
    );
  }

  // Stateless Streamable HTTP: GET/DELETE not needed for stateless sessions
  if (request.method === "GET") {
    return new Response(
      JSON.stringify({
        error: "method_not_allowed",
        message: "DropBag MCP server is stateless Streamable HTTP; send JSON-RPC POST requests.",
      }),
      {
        status: 405,
        headers: { Allow: "POST", "Content-Type": "application/json; charset=utf-8" },
      }
    );
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
  }

  // 3. Load compiled manifest for bag
  const bag = await env.DB.prepare(
    `SELECT id, client_name, agency_name, status, version, manifest_json, zip_r2_key, source_urls_json, notes_text, created_at, updated_at
     FROM bags WHERE id = ? LIMIT 1`
  )
    .bind(bagId)
    .first<BagRecord>();

  if (!bag || !bag.manifest_json) {
    return jsonRpcError(null, -32004, `Brand Kit manifest not ready for bag ${bagId}.`, 404);
  }

  const manifest = JSON.parse(bag.manifest_json) as BrandKitManifest;

  let rpc: JsonRpcRequest;
  try {
    rpc = (await request.json()) as JsonRpcRequest;
  } catch {
    return jsonRpcError(null, -32700, "Parse error: invalid JSON-RPC payload.", 400);
  }

  if (rpc.jsonrpc !== "2.0" || !rpc.method) {
    return jsonRpcError(rpc.id, -32600, "Invalid Request: expected JSON-RPC 2.0.", 400);
  }

  switch (rpc.method) {
    case "initialize":
      return jsonRpcOk(rpc.id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "dropbag-mcp",
          version: "1.0.0",
        },
        instructions: `Read-only Brand Kit context for ${manifest.client_name} (v${manifest.version}). All secrets are scrubbed.`,
      });

    case "notifications/initialized":
      return new Response(null, { status: 202 });

    case "ping":
      return jsonRpcOk(rpc.id, {});

    case "tools/list":
      return jsonRpcOk(rpc.id, { tools: MCP_TOOLS });

    case "tools/call": {
      const toolName = String(rpc.params?.name ?? "");
      const args = (rpc.params?.arguments ?? {}) as Record<string, unknown>;
      return executeMcpTool(rpc.id, toolName, args, manifest, rawKitToken, env);
    }

    default:
      return jsonRpcError(rpc.id, -32601, `Method not found: ${rpc.method}`);
  }
}

function executeMcpTool(
  id: string | number | null | undefined,
  toolName: string,
  args: Record<string, unknown>,
  manifest: BrandKitManifest,
  rawKitToken: string,
  env: Pick<Env, "SANDBOX_ORIGIN">
): Response {
  const wrapToolText = (payload: unknown) =>
    jsonRpcOk(id, {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload, null, 2),
        },
      ],
      structuredContent: payload,
      isError: false,
    });

  switch (toolName) {
    case "get_brand_tokens": {
      const includeOverrides = args.include_overrides !== false;
      const stripOverrides = <T extends { overridden_sources: unknown[] }>(items: T[]) =>
        includeOverrides ? items : items.map(({ overridden_sources: _omitted, ...rest }) => rest);

      return wrapToolText({
        bag_id: manifest.bag_id,
        client_name: manifest.client_name,
        version: manifest.version,
        source_precedence: manifest.brand_tokens.source_precedence,
        colors: stripOverrides(manifest.brand_tokens.colors),
        typography: stripOverrides(manifest.brand_tokens.typography),
      });
    }

    case "get_project_brief":
      return wrapToolText({
        bag_id: manifest.bag_id,
        version: manifest.version,
        project_brief: manifest.project_brief,
        gaps_remaining: manifest.gaps.filter((g) => !g.resolved),
        quarantine_summary: manifest.quarantine_summary,
      });

    case "list_verified_assets": {
      const categoryFilter = typeof args.category === "string" ? args.category : null;
      const vectorsOnly = args.vectors_only === true;

      const filtered = manifest.assets
        .filter((a) => !a.duplicate_of)
        .filter((a) => (!categoryFilter ? true : a.category === categoryFilter))
        .filter((a) => (!vectorsOnly ? true : a.is_vector));

      return wrapToolText({
        bag_id: manifest.bag_id,
        version: manifest.version,
        total_verified: filtered.length,
        deduplicated_skipped: manifest.deduplicated_count,
        assets: filtered,
      });
    }

    case "get_asset_url": {
      const targetPath = typeof args.normalized_path === "string" ? args.normalized_path : "";
      const asset = manifest.assets.find(
        (a) => !a.duplicate_of && a.normalized_path === targetPath
      );
      if (!asset) {
        return jsonRpcOk(id, {
          content: [
            {
              type: "text",
              text: `Asset not found at normalized_path: ${targetPath}`,
            },
          ],
          isError: true,
        });
      }

      const relPath = asset.normalized_path.replace(/^\/+/, "");
      const sandboxBase = env.SANDBOX_ORIGIN.replace(/\/$/, "");
      const downloadUrl = `${sandboxBase}/sandbox/${manifest.bag_id}/${relPath}?token=${encodeURIComponent(rawKitToken)}`;

      return wrapToolText({
        normalized_path: asset.normalized_path,
        mime_type: asset.mime_type,
        sha256: asset.sha256,
        is_vector: asset.is_vector,
        download_url: downloadUrl,
        content_disposition: "attachment",
        isolated_origin: sandboxBase,
      });
    }

    default:
      return jsonRpcError(id, -32602, `Unknown MCP tool: ${toolName}`);
  }
}
