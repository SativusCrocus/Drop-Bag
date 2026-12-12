import { unzipSync, zipSync } from "fflate";
import { scanAndQuarantineSecrets, storeQuarantinedSecrets, type DetectedSecret } from "./quarantine.js";
import { toArrayBuffer, toHex } from "./tokens.js";
import type {
  AssetCategory,
  BagRecord,
  BrandGap,
  BrandKitManifest,
  CompileQueueMessage,
  Env,
  ProjectBrief,
  ReconciledToken,
  TokenSourceType,
  VerifiedAsset,
  VoiceTranscriptResult,
  WebsiteCrawlResult,
} from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

export const SOURCE_PRECEDENCE: TokenSourceType[] = [
  "brand_guidelines_pdf",
  "vector_svg",
  "website_css",
  "raster_or_copy",
];

const SOURCE_PRIORITY: Record<TokenSourceType, number> = {
  brand_guidelines_pdf: 1,
  vector_svg: 2,
  website_css: 3,
  raster_or_copy: 4,
};

const MAX_ZIP_DEPTH = 3;
const MAX_UNPACKED_FILES = 150;
const MAX_UNPACKED_TOTAL_BYTES = 150 * 1024 * 1024;

export interface RawInputFile {
  name: string;
  mime_type?: string;
  bytes: Uint8Array;
}

export interface TokenCandidate {
  role: string;
  name: string;
  value: string;
  source_type: TokenSourceType;
  source_pointer: string;
}

/**
 * Normalizes a filename stem to clean kebab-case while preserving the lowercase extension.
 */
export function toKebabFilename(originalName: string): string {
  const base = originalName.replace(/\\/g, "/").split("/").pop() ?? "untitled";
  const lastDot = base.lastIndexOf(".");
  const rawStem = lastDot > 0 ? base.slice(0, lastDot) : base;
  const rawExt = lastDot > 0 ? base.slice(lastDot).toLowerCase() : "";

  const kebabStem = rawStem
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1-$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

  return `${kebabStem || "asset"}${rawExt}`;
}

export function inferMimeType(filename: string, provided?: string): string {
  if (provided && provided !== "application/octet-stream") return provided;
  const ext = filename.toLowerCase().split(".").pop() ?? "";
  const map: Record<string, string> = {
    svg: "image/svg+xml",
    eps: "application/postscript",
    ai: "application/postscript",
    png: "image/png",
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    webp: "image/webp",
    gif: "image/gif",
    pdf: "application/pdf",
    txt: "text/plain",
    md: "text/markdown",
    json: "application/json",
    zip: "application/zip",
    webm: "audio/webm",
    mp3: "audio/mpeg",
    m4a: "audio/mp4",
    wav: "audio/wav",
    ogg: "audio/ogg",
    mp4: "video/mp4",
    html: "text/html",
    css: "text/css",
  };
  return map[ext] ?? "application/octet-stream";
}

export function classifyAssetCategory(filename: string, mimeType: string): AssetCategory {
  const lower = filename.toLowerCase();
  const ext = lower.split(".").pop() ?? "";

  if (ext === "svg" || ext === "ai" || ext === "eps" || mimeType === "image/svg+xml") {
    return "01-logos-vector";
  }
  if (
    (ext === "png" || ext === "jpg" || ext === "jpeg" || ext === "webp") &&
    /(logo|mark|wordmark|icon|badge|emblem|monogram|lockup)/i.test(lower)
  ) {
    return "02-logos-raster";
  }
  if (
    ext === "pdf" ||
    /(brand|guideline|styleguide|style-guide|identity|deck|book|spec)/i.test(lower)
  ) {
    return "03-brand-docs";
  }
  if (
    mimeType.startsWith("audio/") ||
    ext === "txt" ||
    ext === "md" ||
    /(brief|transcript|notes|voice|intake|questionnaire|readme)/i.test(lower)
  ) {
    return "05-brief-and-transcript";
  }
  return "04-media";
}

function isJunkEntry(path: string): boolean {
  const normalized = path.replace(/\\/g, "/");
  return (
    normalized.startsWith("__MACOSX/") ||
    normalized.includes("/__MACOSX/") ||
    normalized.endsWith("/") ||
    /(^|\/)(\.DS_Store|Thumbs\.db|desktop\.ini)$/i.test(normalized)
  );
}

/**
 * Stage 1A: Recursively unpacks nested ZIP archives (up to MAX_ZIP_DEPTH)
 * with zip-bomb guards on entry count and total uncompressed bytes.
 */
export function unpackNestedFiles(
  inputs: RawInputFile[],
  depth = 0,
  state = { totalFiles: 0, totalBytes: 0 }
): RawInputFile[] {
  const output: RawInputFile[] = [];

  for (const file of inputs) {
    if (isJunkEntry(file.name)) continue;

    const ext = file.name.toLowerCase().split(".").pop() ?? "";
    const isZip =
      ext === "zip" ||
      file.mime_type === "application/zip" ||
      (file.bytes.length >= 4 &&
        file.bytes[0] === 0x50 &&
        file.bytes[1] === 0x4b &&
        file.bytes[2] === 0x03 &&
        file.bytes[3] === 0x04);

    if (isZip && depth < MAX_ZIP_DEPTH) {
      try {
        const entries = unzipSync(file.bytes);
        const nested: RawInputFile[] = [];
        for (const [entryPath, entryBytes] of Object.entries(entries)) {
          if (isJunkEntry(entryPath) || entryBytes.length === 0) continue;
          state.totalFiles += 1;
          state.totalBytes += entryBytes.length;
          if (state.totalFiles > MAX_UNPACKED_FILES || state.totalBytes > MAX_UNPACKED_TOTAL_BYTES) {
            break;
          }
          nested.push({
            name: entryPath,
            mime_type: inferMimeType(entryPath),
            bytes: entryBytes,
          });
        }
        output.push(...unpackNestedFiles(nested, depth + 1, state));
        continue;
      } catch {
        // Corrupt or non-standard ZIP: treat as opaque file rather than crashing pipeline
      }
    }

    state.totalFiles += 1;
    state.totalBytes += file.bytes.length;
    if (state.totalFiles <= MAX_UNPACKED_FILES && state.totalBytes <= MAX_UNPACKED_TOTAL_BYTES) {
      output.push({
        ...file,
        mime_type: inferMimeType(file.name, file.mime_type),
      });
    }
  }

  return output;
}

export interface ImageInspection {
  is_vector: boolean;
  width_px?: number;
  height_px?: number;
  dpi?: number;
  extracted_colors?: string[];
  extracted_fonts?: string[];
}

function normalizeHex(hex: string): string {
  const clean = hex.trim().toUpperCase();
  if (/^#[0-9A-F]{3}$/.test(clean)) {
    return `#${clean[1]}${clean[1]}${clean[2]}${clean[2]}${clean[3]}${clean[3]}`;
  }
  return clean;
}

export function extractHexColors(text: string): string[] {
  const matches = text.match(/#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g) ?? [];
  const unique = new Set<string>();
  for (const m of matches) {
    unique.add(normalizeHex(m));
  }
  return Array.from(unique);
}

export function extractFontNames(text: string): string[] {
  const fonts = new Set<string>();
  const generic = new Set([
    "sans-serif",
    "serif",
    "monospace",
    "cursive",
    "fantasy",
    "system-ui",
    "inherit",
    "initial",
    "unset",
  ]);

  // CSS / SVG font-family declarations
  const cssRegex = /font-family\s*[:=]\s*["']?([^;"'\n<>]+)["']?/gi;
  for (const match of text.matchAll(cssRegex)) {
    const families = match[1].split(",");
    for (const raw of families) {
      const cleaned = raw.replace(/['"]/g, "").trim();
      if (cleaned && !generic.has(cleaned.toLowerCase()) && cleaned.length <= 48) {
        fonts.add(cleaned);
      }
    }
  }

  // PDF /BaseFont entries (e.g., /BaseFont /Fraunces-Bold or /Inter-Regular)
  const pdfFontRegex = /\/BaseFont\s*\/(?:[A-Z]{6}\+)?([A-Za-z0-9_-]+)/g;
  for (const match of text.matchAll(pdfFontRegex)) {
    const cleaned = match[1].split("-")[0].replace(/_/g, " ").trim();
    if (cleaned && cleaned.length >= 2 && cleaned.length <= 48) {
      fonts.add(cleaned);
    }
  }

  // Google Fonts links
  const gFontRegex = /fonts\.googleapis\.com\/css2?\?[^"'\s]*family=([^&"'\s]+)/gi;
  for (const match of text.matchAll(gFontRegex)) {
    const decoded = decodeURIComponent(match[1]).split(":")[0].replace(/\+/g, " ").trim();
    if (decoded && !generic.has(decoded.toLowerCase())) {
      fonts.add(decoded);
    }
  }

  return Array.from(fonts);
}

function inspectPng(bytes: Uint8Array): ImageInspection {
  const result: ImageInspection = { is_vector: false };
  // PNG signature: 89 50 4E 47 0D 0A 1A 0A
  if (bytes.length < 24 || bytes[0] !== 0x89 || bytes[1] !== 0x50) {
    return result;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  result.width_px = view.getUint32(16, false);
  result.height_px = view.getUint32(20, false);

  // Scan chunks for pHYs (pixels per unit) to compute DPI
  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const chunkLen = view.getUint32(offset, false);
    const chunkType = String.fromCharCode(
      bytes[offset + 4],
      bytes[offset + 5],
      bytes[offset + 6],
      bytes[offset + 7]
    );
    if (chunkType === "pHYs" && chunkLen === 9 && offset + 17 <= bytes.length) {
      const ppuX = view.getUint32(offset + 8, false);
      const unit = bytes[offset + 16];
      if (unit === 1 && ppuX > 0) {
        // unit 1 = meters -> convert to inches (0.0254 m/in)
        result.dpi = Math.round(ppuX * 0.0254);
      }
      break;
    }
    if (chunkType === "IEND") break;
    offset += 12 + chunkLen;
  }
  if (!result.dpi) {
    result.dpi = 72; // Default web PNG DPI when pHYs is absent
  }
  return result;
}

function inspectJpeg(bytes: Uint8Array): ImageInspection {
  const result: ImageInspection = { is_vector: false, dpi: 72 };
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return result;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 2;
  while (offset + 4 < bytes.length) {
    if (bytes[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    const marker = bytes[offset + 1];
    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
    if (offset + 4 > bytes.length) break;
    const segmentLength = view.getUint16(offset + 2, false);
    if (segmentLength < 2 || offset + 2 + segmentLength > bytes.length) break;

    // APP0 JFIF header for DPI
    if (
      marker === 0xe0 &&
      segmentLength >= 14 &&
      bytes[offset + 4] === 0x4a && // 'J'
      bytes[offset + 5] === 0x46 // 'F'
    ) {
      const units = bytes[offset + 11];
      const xDensity = view.getUint16(offset + 12, false);
      if (units === 1 && xDensity > 0) {
        result.dpi = xDensity; // dots per inch
      } else if (units === 2 && xDensity > 0) {
        result.dpi = Math.round(xDensity * 2.54); // dots per cm
      }
    }

    // SOF0, SOF1, SOF2 frames for dimensions
    if ((marker === 0xc0 || marker === 0xc1 || marker === 0xc2) && segmentLength >= 7) {
      result.height_px = view.getUint16(offset + 5, false);
      result.width_px = view.getUint16(offset + 7, false);
    }

    offset += 2 + segmentLength;
  }
  return result;
}

function inspectSvg(bytes: Uint8Array): ImageInspection {
  const text = decoder.decode(bytes);
  const result: ImageInspection = {
    is_vector: true,
    extracted_colors: extractHexColors(text),
    extracted_fonts: extractFontNames(text),
  };

  const vbMatch = text.match(/viewBox\s*=\s*["'][\d.-]+\s+[\d.-]+\s+([\d.]+)\s+([\d.]+)["']/i);
  if (vbMatch) {
    result.width_px = Math.round(Number(vbMatch[1]));
    result.height_px = Math.round(Number(vbMatch[2]));
  } else {
    const wMatch = text.match(/\bwidth\s*=\s*["']([\d.]+)/i);
    const hMatch = text.match(/\bheight\s*=\s*["']([\d.]+)/i);
    if (wMatch) result.width_px = Math.round(Number(wMatch[1]));
    if (hMatch) result.height_px = Math.round(Number(hMatch[1]));
  }

  return result;
}

function inspectPdf(bytes: Uint8Array): ImageInspection {
  const text = decoder.decode(bytes);
  return {
    is_vector: true,
    extracted_colors: extractHexColors(text),
    extracted_fonts: extractFontNames(text),
  };
}

/**
 * Stage 1B: Inspects an individual file for vector/raster status, dimensions, DPI, colors, and fonts.
 */
export function inspectAssetMetadata(
  filename: string,
  mimeType: string,
  bytes: Uint8Array
): ImageInspection {
  const ext = filename.toLowerCase().split(".").pop() ?? "";
  if (ext === "svg" || mimeType === "image/svg+xml") {
    return inspectSvg(bytes);
  }
  if (ext === "pdf" || mimeType === "application/pdf") {
    return inspectPdf(bytes);
  }
  if (ext === "png" || mimeType === "image/png") {
    return inspectPng(bytes);
  }
  if (ext === "jpg" || ext === "jpeg" || mimeType === "image/jpeg") {
    return inspectJpeg(bytes);
  }
  if (ext === "ai" || ext === "eps") {
    return { is_vector: true };
  }
  return { is_vector: false };
}

function isSafeExternalUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host === "::1" ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Stage 2: Website Brand Crawl — extracts CSS `:root` custom properties,
 * web fonts, OG/favicon assets, and headline copy from a pasted URL.
 */
export async function crawlWebsiteBrand(
  url: string,
  fetchImpl: typeof fetch = fetch
): Promise<WebsiteCrawlResult> {
  const empty: WebsiteCrawlResult = {
    url,
    headlines: [],
    css_custom_properties: {},
    hex_colors: [],
    web_fonts: [],
  };

  if (!isSafeExternalUrl(url)) {
    return empty;
  }

  try {
    const resp = await fetchImpl(url, {
      headers: {
        "User-Agent": "DropBag-BrandCrawler/1.0 (+https://dropbag.io)",
        Accept: "text/html,application/xhtml+xml",
      },
    });
    if (!resp.ok) return empty;
    const html = await resp.text();
    return parseWebsiteHtml(url, html);
  } catch {
    return empty;
  }
}

export function parseWebsiteHtml(url: string, html: string): WebsiteCrawlResult {
  const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
  const descMatch = html.match(
    /<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i
  );
  const ogMatch =
    html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i) ??
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:image["']/i);
  const faviconMatch = html.match(
    /<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]+href=["']([^"']+)["']/i
  );

  const headlines: string[] = [];
  for (const m of html.matchAll(/<h[12][^>]*>([\s\S]*?)<\/h[12]>/gi)) {
    const text = m[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    if (text && text.length <= 200) {
      headlines.push(text);
    }
  }

  const cssCustomProps: Record<string, string> = {};
  const cssVarRegex = /(--[a-zA-Z0-9_-]+)\s*:\s*([^;}\n]+)/g;
  for (const m of html.matchAll(cssVarRegex)) {
    cssCustomProps[m[1].trim()] = m[2].trim();
  }

  const hexSet = new Set<string>();
  for (const val of Object.values(cssCustomProps)) {
    for (const hex of extractHexColors(val)) {
      hexSet.add(hex);
    }
  }
  // Also scan <style> blocks for hex colors
  for (const styleBlock of html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi)) {
    for (const hex of extractHexColors(styleBlock[1])) {
      hexSet.add(hex);
    }
  }

  const resolveRel = (href?: string): string | undefined => {
    if (!href) return undefined;
    try {
      return new URL(href, url).toString();
    } catch {
      return href;
    }
  };

  return {
    url,
    title: titleMatch?.[1]?.trim(),
    meta_description: descMatch?.[1]?.trim(),
    headlines: headlines.slice(0, 8),
    css_custom_properties: cssCustomProps,
    hex_colors: Array.from(hexSet),
    web_fonts: extractFontNames(html),
    og_image: resolveRel(ogMatch?.[1]),
    favicon: resolveRel(faviconMatch?.[1]),
  };
}

/**
 * Stage 3: Batch Voice Transcription adapter supporting Deepgram Nova-3 and AssemblyAI
 * for 2-minute Hold-to-Talk client voice notes.
 */
export async function transcribeVoiceNote(
  audioBytes: Uint8Array,
  mimeType: string,
  sourceFile: string,
  env: Pick<Env, "DEEPGRAM_API_KEY" | "ASSEMBLYAI_API_KEY">,
  fetchImpl: typeof fetch = fetch
): Promise<{
  result: VoiceTranscriptResult;
  detected_secrets: DetectedSecret[];
}> {
  let rawTranscript = "";
  let durationSeconds = Math.max(1, Math.round(audioBytes.length / 16000));
  let provider: VoiceTranscriptResult["provider"] = "local-fallback";

  if (env.DEEPGRAM_API_KEY) {
    const dgResp = await fetchImpl(
      "https://api.deepgram.com/v1/listen?model=nova-3&smart_format=true&diarize=true&punctuate=true",
      {
        method: "POST",
        headers: {
          Authorization: `Token ${env.DEEPGRAM_API_KEY}`,
          "Content-Type": mimeType || "audio/webm",
        },
        body: toArrayBuffer(audioBytes),
      }
    );
    if (dgResp.ok) {
      const data = (await dgResp.json()) as {
        metadata?: { duration?: number };
        results?: {
          channels?: Array<{ alternatives?: Array<{ transcript?: string }> }>;
        };
      };
      rawTranscript = data.results?.channels?.[0]?.alternatives?.[0]?.transcript ?? "";
      if (data.metadata?.duration) {
        durationSeconds = Math.round(data.metadata.duration);
      }
      provider = "deepgram-nova-3";
    }
  } else if (env.ASSEMBLYAI_API_KEY) {
    const uploadResp = await fetchImpl("https://api.assemblyai.com/v2/upload", {
      method: "POST",
      headers: {
        authorization: env.ASSEMBLYAI_API_KEY,
        "content-type": "application/octet-stream",
      },
      body: toArrayBuffer(audioBytes),
    });
    if (uploadResp.ok) {
      const { upload_url } = (await uploadResp.json()) as { upload_url: string };
      const txResp = await fetchImpl("https://api.assemblyai.com/v2/transcript", {
        method: "POST",
        headers: {
          authorization: env.ASSEMBLYAI_API_KEY,
          "content-type": "application/json",
        },
        body: JSON.stringify({ audio_url: upload_url, speech_model: "best" }),
      });
      if (txResp.ok) {
        const txData = (await txResp.json()) as {
          text?: string;
          audio_duration?: number;
        };
        rawTranscript = txData.text ?? "";
        if (txData.audio_duration) {
          durationSeconds = Math.round(txData.audio_duration);
        }
        provider = "assemblyai";
      }
    }
  } else {
    // Allow plain-text mock audio notes in local dev/testing
    const maybeText = decoder.decode(audioBytes);
    if (/^[\x20-\x7E\r\n\t]{10,}$/.test(maybeText.trim())) {
      rawTranscript = maybeText.trim();
    } else {
      rawTranscript = `Voice memo captured (${durationSeconds}s). Configure DEEPGRAM_API_KEY or ASSEMBLYAI_API_KEY for cloud Nova-3 transcription.`;
    }
  }

  // Quarantine any spoken credentials/passwords BEFORE storing transcript
  const scan = scanAndQuarantineSecrets(rawTranscript, sourceFile);

  return {
    result: {
      provider,
      duration_seconds: durationSeconds,
      language: "en",
      transcript_text: scan.scrubbed_text,
      redacted_secret_count: scan.detected_secrets.length,
      source_file: sourceFile,
    },
    detected_secrets: scan.detected_secrets,
  };
}

/**
 * Stage 4A: Deterministic Brand Token Reconciliation.
 * Resolves conflicting token candidates for the same role using strict source-pointer precedence:
 * brand_guidelines_pdf (1) > vector_svg (2) > website_css (3) > raster_or_copy (4).
 */
export function reconcileTokensWithPrecedence(candidates: TokenCandidate[]): ReconciledToken[] {
  const byRole = new Map<string, TokenCandidate[]>();
  for (const c of candidates) {
    const key = c.role.toLowerCase();
    const list = byRole.get(key) ?? [];
    list.push(c);
    byRole.set(key, list);
  }

  const reconciled: ReconciledToken[] = [];
  for (const [role, list] of byRole.entries()) {
    const sorted = [...list].sort((a, b) => {
      const pDiff = SOURCE_PRIORITY[a.source_type] - SOURCE_PRIORITY[b.source_type];
      if (pDiff !== 0) return pDiff;
      return a.source_pointer.localeCompare(b.source_pointer);
    });

    const winner = sorted[0];
    const overridden: ReconciledToken["overridden_sources"] = [];
    const seenOverridden = new Set<string>();

    for (let i = 1; i < sorted.length; i++) {
      const item = sorted[i];
      const dedupKey = `${item.value}|${item.source_pointer}`;
      if (item.value.toLowerCase() !== winner.value.toLowerCase() && !seenOverridden.has(dedupKey)) {
        seenOverridden.add(dedupKey);
        overridden.push({
          value: item.value,
          source_type: item.source_type,
          source_pointer: item.source_pointer,
        });
      }
    }

    const confidenceByPriority: Record<TokenSourceType, number> = {
      brand_guidelines_pdf: 0.99,
      vector_svg: 0.94,
      website_css: 0.88,
      raster_or_copy: 0.72,
    };

    reconciled.push({
      name: winner.name,
      role,
      value: winner.value,
      source_type: winner.source_type,
      source_pointer: winner.source_pointer,
      confidence: confidenceByPriority[winner.source_type],
      overridden_sources: overridden,
    });
  }

  return reconciled.sort((a, b) => a.role.localeCompare(b.role));
}

/**
 * Generates actionable gaps with patch requests so clients can upload
 * only missing assets (e.g., vector SVG or high-res media) to compile v2.
 */
export function detectBrandGaps(
  assets: VerifiedAsset[],
  voiceTranscripts: VoiceTranscriptResult[],
  notesText: string,
  appOrigin: string,
): BrandGap[] {
  const gaps: BrandGap[] = [];
  const baseDropUrl = `${appOrigin.replace(/\/$/, "")}/`;

  const vectorLogos = assets.filter((a) => a.category === "01-logos-vector" && !a.duplicate_of);
  const rasterLogos = assets.filter((a) => a.category === "02-logos-raster" && !a.duplicate_of);
  const brandDocs = assets.filter((a) => a.category === "03-brand-docs" && !a.duplicate_of);
  const mediaAssets = assets.filter((a) => a.category === "04-media" && !a.duplicate_of);
  const briefDocs = assets.filter((a) => a.category === "05-brief-and-transcript" && !a.duplicate_of);

  if (vectorLogos.length === 0) {
    gaps.push({
      id: "gap-vector-logo",
      severity: "critical",
      category: "01-logos-vector",
      title: "Missing Vector Primary Logo (SVG / EPS / AI)",
      reason:
        "No scalable vector logo was found. Vector files prevent pixelation across print, retina displays, and favicon exports.",
      expected_formats: [".svg", ".eps", ".ai"],
      patch_url: `${baseDropUrl}?patch=gap-vector-logo&accept=.svg,.eps,.ai`,
      resolved: false,
    });
  }

  const lowResRasters = [...rasterLogos, ...mediaAssets].filter(
    (a) =>
      !a.is_vector &&
      ((a.width_px !== undefined && a.width_px < 1000) || (a.dpi !== undefined && a.dpi < 150))
  );
  if (lowResRasters.length > 0 && vectorLogos.length === 0) {
    gaps.push({
      id: "gap-highres-media",
      severity: "recommended",
      category: "02-logos-raster",
      title: "Low-Resolution Raster Assets Detected (< 1000px or < 150 DPI)",
      reason: `Detected ${lowResRasters.length} low-res raster file(s) (${lowResRasters
        .map((r) => `${r.original_name} ${r.width_px ?? "?"}x${r.height_px ?? "?"}px @ ${r.dpi ?? 72}dpi`)
        .join(", ")}). Upload high-res PNG/TIFF or vector source.`,
      expected_formats: [".png", ".svg", ".jpg"],
      patch_url: `${baseDropUrl}?patch=gap-highres-media&accept=.png,.svg,.jpg`,
      resolved: false,
    });
  }

  if (brandDocs.length === 0) {
    gaps.push({
      id: "gap-brand-guidelines",
      severity: "recommended",
      category: "03-brand-docs",
      title: "No Brand Guidelines PDF Uploaded",
      reason:
        "Uploading a brand book PDF provides highest-precedence hex colors, typography weights, and spacing rules.",
      expected_formats: [".pdf"],
      patch_url: `${baseDropUrl}?patch=gap-brand-guidelines&accept=.pdf`,
      resolved: false,
    });
  }

  if (voiceTranscripts.length === 0 && briefDocs.length === 0 && notesText.trim().length < 20) {
    gaps.push({
      id: "gap-project-brief",
      severity: "recommended",
      category: "05-brief-and-transcript",
      title: "Missing Project Brief or Voice Dump",
      reason:
        "Record a 60-second Hold-to-Talk voice note or drop a project brief doc so AI coding/design tools have full project context.",
      expected_formats: [".txt", ".md", ".webm", ".m4a"],
      patch_url: `${baseDropUrl}?patch=gap-project-brief&mode=voice`,
      resolved: false,
    });
  }

  return gaps;
}

export interface CompileBagInput {
  bagId: string;
  clientName: string;
  agencyName: string;
  rawFiles: RawInputFile[];
  urls: string[];
  notesText: string;
  previousManifest?: BrandKitManifest | null;
  previousFiles?: Record<string, Uint8Array>;
  patchGapId?: string;
  env: Pick<
    Env,
    "APP_ORIGIN" | "SANDBOX_ORIGIN" | "ENCRYPTION_KEY" | "DEEPGRAM_API_KEY" | "ASSEMBLYAI_API_KEY"
  >;
  db?: D1Database;
  sandboxBucket?: R2Bucket;
  fetchImpl?: typeof fetch;
  now?: Date;
}

export interface CompileBagOutput {
  manifest: BrandKitManifest;
  zipBytes: Uint8Array;
  normalizedFiles: Record<string, Uint8Array>;
  quarantinedSecrets: DetectedSecret[];
}

/**
 * Full 4-stage deterministic DropBag compiler.
 * Supports initial `v1` compilation and incremental `v1 -> v2` gap patching.
 */
export async function compileBagFromInputs(input: CompileBagInput): Promise<CompileBagOutput> {
  const now = input.now ?? new Date();
  const fetchImpl = input.fetchImpl ?? fetch;
  const version = (input.previousManifest?.version ?? 0) + 1;

  const allSecrets: DetectedSecret[] = [];
  const colorCandidates: TokenCandidate[] = [];
  const fontCandidates: TokenCandidate[] = [];

  // Seed prior v1 assets & normalized files when patching to v2
  const verifiedAssets: VerifiedAsset[] = input.previousManifest
    ? [...input.previousManifest.assets]
    : [];
  const seenHashes = new Map<string, string>(); // sha256 -> normalized_path
  for (const existing of verifiedAssets) {
    if (!existing.duplicate_of) {
      seenHashes.set(existing.sha256, existing.normalized_path);
    }
  }

  const normalizedFiles: Record<string, Uint8Array> = {
    ...(input.previousFiles ?? {}),
  };

  // Preserve prior token candidates from v1 manifest so patching v2 never loses v1 tokens
  if (input.previousManifest) {
    for (const c of input.previousManifest.brand_tokens.colors) {
      colorCandidates.push({
        role: c.role,
        name: c.name,
        value: c.value,
        source_type: c.source_type,
        source_pointer: c.source_pointer,
      });
      for (const ov of c.overridden_sources) {
        colorCandidates.push({
          role: c.role,
          name: c.name,
          value: ov.value,
          source_type: ov.source_type,
          source_pointer: ov.source_pointer,
        });
      }
    }
    for (const f of input.previousManifest.brand_tokens.typography) {
      fontCandidates.push({
        role: f.role,
        name: f.name,
        value: f.value,
        source_type: f.source_type,
        source_pointer: f.source_pointer,
      });
      for (const ov of f.overridden_sources) {
        fontCandidates.push({
          role: f.role,
          name: f.name,
          value: ov.value,
          source_type: ov.source_type,
          source_pointer: ov.source_pointer,
        });
      }
    }
  }

  // Scrub client notes BEFORE any synthesis
  const notesScan = scanAndQuarantineSecrets(input.notesText ?? "", "client-notes.txt");
  allSecrets.push(...notesScan.detected_secrets);
  const scrubbedNotes = notesScan.scrubbed_text;

  // Stage 1: Deterministic Inspection (Unpack nested ZIPs, SHA-256 dedup, inspect, normalize)
  const unpackedFiles = unpackNestedFiles(input.rawFiles);
  let deduplicatedCount = input.previousManifest?.deduplicated_count ?? 0;
  const voiceTranscripts: VoiceTranscriptResult[] = input.previousManifest
    ? [...input.previousManifest.voice_transcripts]
    : [];
  const briefTexts: string[] = [];
  if (scrubbedNotes.trim()) {
    briefTexts.push(scrubbedNotes.trim());
  }

  const usedPaths = new Set<string>(Object.keys(normalizedFiles));

  for (const raw of unpackedFiles) {
    const mimeType = inferMimeType(raw.name, raw.mime_type);
    const category = classifyAssetCategory(raw.name, mimeType);
    let finalBytes = raw.bytes;

    // Quarantine secrets from text-bearing uploads BEFORE storing in kit or manifest
    const isTextLike =
      mimeType.startsWith("text/") ||
      mimeType === "application/json" ||
      mimeType === "image/svg+xml" ||
      mimeType === "application/pdf";

    if (isTextLike) {
      const decoded = decoder.decode(raw.bytes);
      const scan = scanAndQuarantineSecrets(decoded, raw.name);
      if (scan.detected_secrets.length > 0) {
        allSecrets.push(...scan.detected_secrets);
        finalBytes = encoder.encode(scan.scrubbed_text);
      }
      if (category === "05-brief-and-transcript" && !mimeType.startsWith("audio/")) {
        briefTexts.push(scan.scrubbed_text.trim());
      }
    }

    const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(finalBytes));
    const sha256 = toHex(new Uint8Array(digest));

    if (seenHashes.has(sha256)) {
      deduplicatedCount += 1;
      verifiedAssets.push({
        id: `ast_${sha256.slice(0, 10)}`,
        original_name: raw.name,
        normalized_path: seenHashes.get(sha256)!,
        category,
        mime_type: mimeType,
        size_bytes: finalBytes.length,
        sha256,
        is_vector: mimeType === "image/svg+xml" || mimeType === "application/pdf",
        duplicate_of: seenHashes.get(sha256),
      });
      continue;
    }

    const kebabFile = toKebabFilename(raw.name);
    let normalizedPath = `/${category}/${kebabFile}`;
    let collisionIdx = 2;
    while (usedPaths.has(normalizedPath)) {
      const dot = kebabFile.lastIndexOf(".");
      const stem = dot > 0 ? kebabFile.slice(0, dot) : kebabFile;
      const ext = dot > 0 ? kebabFile.slice(dot) : "";
      normalizedPath = `/${category}/${stem}-${collisionIdx}${ext}`;
      collisionIdx += 1;
    }

    usedPaths.add(normalizedPath);
    seenHashes.set(sha256, normalizedPath);
    normalizedFiles[normalizedPath] = finalBytes;

    const inspection = inspectAssetMetadata(raw.name, mimeType, finalBytes);
    verifiedAssets.push({
      id: `ast_${sha256.slice(0, 10)}`,
      original_name: raw.name,
      normalized_path: normalizedPath,
      category,
      mime_type: mimeType,
      size_bytes: finalBytes.length,
      sha256,
      is_vector: inspection.is_vector,
      width_px: inspection.width_px,
      height_px: inspection.height_px,
      dpi: inspection.dpi,
      extracted_colors: inspection.extracted_colors,
      extracted_fonts: inspection.extracted_fonts,
    });

    // Feed color & typography token candidates with explicit source pointers
    const sourceType: TokenSourceType =
      mimeType === "application/pdf"
        ? "brand_guidelines_pdf"
        : mimeType === "image/svg+xml"
          ? "vector_svg"
          : "raster_or_copy";

    const colorRoles = ["primary", "secondary", "accent", "surface"];
    (inspection.extracted_colors ?? []).slice(0, 4).forEach((hex, idx) => {
      colorCandidates.push({
        role: colorRoles[idx] ?? `color-${idx + 1}`,
        name: `Brand ${colorRoles[idx] ?? `Color ${idx + 1}`}`,
        value: hex,
        source_type: sourceType,
        source_pointer: `${normalizedPath}#color-${idx + 1}`,
      });
    });

    const fontRoles = ["display", "body", "mono"];
    (inspection.extracted_fonts ?? []).slice(0, 3).forEach((font, idx) => {
      fontCandidates.push({
        role: fontRoles[idx] ?? `font-${idx + 1}`,
        name: `${fontRoles[idx] ?? `Font ${idx + 1}`} Typeface`,
        value: font,
        source_type: sourceType,
        source_pointer: `${normalizedPath}#font-${idx + 1}`,
      });
    });

    // Stage 3: Batch Voice Transcription for audio drops
    if (mimeType.startsWith("audio/")) {
      const { result, detected_secrets } = await transcribeVoiceNote(
        finalBytes,
        mimeType,
        normalizedPath,
        input.env,
        fetchImpl
      );
      allSecrets.push(...detected_secrets);
      voiceTranscripts.push(result);
      briefTexts.push(result.transcript_text);

      const transcriptPath = `/05-brief-and-transcript/${kebabFile.replace(/\.[^.]+$/, "")}-transcript.md`;
      normalizedFiles[transcriptPath] = encoder.encode(
        `# Voice Note Transcript (${result.provider})\n\n` +
          `- Source: ${normalizedPath}\n` +
          `- Duration: ${result.duration_seconds}s\n` +
          `- Quarantined Secrets Redacted: ${result.redacted_secret_count}\n\n` +
          `${result.transcript_text}\n`
      );
    }
  }

  // Stage 2: Website Brand Crawl
  const websiteCrawls: WebsiteCrawlResult[] = input.previousManifest
    ? [...input.previousManifest.website_crawls]
    : [];
  const crawledUrls = new Set(websiteCrawls.map((c) => c.url));

  for (const url of input.urls) {
    if (!url || crawledUrls.has(url)) continue;
    const crawl = await crawlWebsiteBrand(url, fetchImpl);
    crawledUrls.add(url);
    websiteCrawls.push(crawl);

    const colorRoles = ["primary", "secondary", "accent", "surface"];
    crawl.hex_colors.slice(0, 4).forEach((hex, idx) => {
      colorCandidates.push({
        role: colorRoles[idx] ?? `color-${idx + 1}`,
        name: `Brand ${colorRoles[idx] ?? `Color ${idx + 1}`}`,
        value: hex,
        source_type: "website_css",
        source_pointer: `${url}#css-color-${idx + 1}`,
      });
    });

    const fontRoles = ["display", "body", "mono"];
    crawl.web_fonts.slice(0, 3).forEach((font, idx) => {
      fontCandidates.push({
        role: fontRoles[idx] ?? `font-${idx + 1}`,
        name: `${fontRoles[idx] ?? `Font ${idx + 1}`} Typeface`,
        value: font,
        source_type: "website_css",
        source_pointer: `${url}#css-font-${idx + 1}`,
      });
    });
  }

  // Store scrubbed brief summary in /05-brief-and-transcript/project-brief.md
  if (scrubbedNotes.trim()) {
    normalizedFiles["/05-brief-and-transcript/client-notes.md"] = encoder.encode(
      `# Client Onboarding Notes\n\n${scrubbedNotes.trim()}\n`
    );
  }

  // Stage 4: Structured Compilation (reconcile tokens, synthesize brief, compute gaps)
  const reconciledColors = reconcileTokensWithPrecedence(colorCandidates);
  const reconciledTypography = reconcileTokensWithPrecedence(fontCandidates);

  const allHeadlines = websiteCrawls.flatMap((w) => w.headlines).slice(0, 6);
  const combinedBriefText = briefTexts.join("\n\n").trim();

  const projectBrief: ProjectBrief = {
    client_name: input.clientName,
    summary:
      combinedBriefText.slice(0, 420) ||
      websiteCrawls[0]?.meta_description ||
      `Compiled brand kit and onboarding assets for ${input.clientName}.`,
    objectives: extractBulletItems(combinedBriefText, ["goal", "objective", "launch", "rebuild", "redesign"])
      .length > 0
      ? extractBulletItems(combinedBriefText, ["goal", "objective", "launch", "rebuild", "redesign"])
      : ["Establish consistent visual identity across web and digital touchpoints"],
    target_audience:
      extractBulletItems(combinedBriefText, ["audience", "customer", "buyer", "target"]).length > 0
        ? extractBulletItems(combinedBriefText, ["audience", "customer", "buyer", "target"])
        : ["Primary brand customers and prospective partners"],
    deliverables:
      extractBulletItems(combinedBriefText, ["deliverable", "shopify", "webflow", "landing", "site", "store"]).length > 0
        ? extractBulletItems(combinedBriefText, ["deliverable", "shopify", "webflow", "landing", "site", "store"])
        : ["Reusable Brand Kit", "Normalized Asset Archive", "MCP Context Endpoint"],
    tone_and_voice: ["Clear", "Consistent", "On-brand"],
    constraints:
      allSecrets.length > 0
        ? [
            `${allSecrets.length} credential(s) intercepted and scrubbed from reusable kit artifacts; accessible only via 24h owner burn-after-read drawer.`,
          ]
        : ["No sensitive credentials detected in onboarding payload."],
    website_headlines: allHeadlines,
    voice_transcript_excerpt: voiceTranscripts[0]?.transcript_text.slice(0, 320),
  };

  const gaps = detectBrandGaps(
    verifiedAssets,
    voiceTranscripts,
    scrubbedNotes,
    input.env.APP_ORIGIN,
  );

  // If previous manifest had gaps that are now satisfied, record them as resolved in v2
  if (input.previousManifest) {
    const activeIds = new Set(gaps.map((g) => g.id));
    for (const prevGap of input.previousManifest.gaps) {
      if (!activeIds.has(prevGap.id)) {
        gaps.push({
          ...prevGap,
          resolved: true,
        });
      }
    }
  }

  const zipR2Key = `sandbox/${input.bagId}/v${version}/${toKebabFilename(input.clientName)}-brand-kit-v${version}.zip`;

  const prevSecretCount = input.previousManifest?.quarantine_summary.total_intercepted ?? 0;
  const secretTypesSet = new Set([
    ...(input.previousManifest?.quarantine_summary.secret_types ?? []),
    ...allSecrets.map((s) => s.secret_type),
  ]);

  const manifest: BrandKitManifest = {
    schema_version: "1.0.0",
    bag_id: input.bagId,
    version,
    compiled_at: now.toISOString(),
    client_name: input.clientName,
    agency_name: input.agencyName,
    brand_tokens: {
      colors: reconciledColors,
      typography: reconciledTypography,
      source_precedence: [...SOURCE_PRECEDENCE],
    },
    project_brief: projectBrief,
    assets: verifiedAssets,
    deduplicated_count: deduplicatedCount,
    website_crawls: websiteCrawls,
    voice_transcripts: voiceTranscripts,
    gaps,
    quarantine_summary: {
      total_intercepted: prevSecretCount + allSecrets.length,
      secret_types: Array.from(secretTypesSet),
      drawer_expires_in_hours: 24,
      drawer_access_scope: "owner_token_only",
    },
    zip_r2_key: zipR2Key,
    mcp_endpoint: `${input.env.APP_ORIGIN.replace(/\/$/, "")}/mcp/${input.bagId}`,
  };

  // Write manifest.json into the normalized archive
  normalizedFiles["/manifest.json"] = encoder.encode(JSON.stringify(manifest, null, 2));

  // Build clean ZIP archive (strip leading slashes for ZIP standard compliance)
  const zipEntries: Record<string, Uint8Array> = {};
  for (const [path, bytes] of Object.entries(normalizedFiles)) {
    zipEntries[path.replace(/^\/+/, "")] = bytes;
  }
  const zipBytes = zipSync(zipEntries, { level: 6 });

  // Persist quarantined secrets to D1 if DB is wired
  if (input.db && allSecrets.length > 0) {
    await storeQuarantinedSecrets(input.db, input.bagId, allSecrets, input.env.ENCRYPTION_KEY, now);
  }

  // Persist individual sandboxed assets & clean ZIP to DROPBAG_SANDBOX R2 if wired
  if (input.sandboxBucket) {
    for (const [path, bytes] of Object.entries(normalizedFiles)) {
      const cleanRel = path.replace(/^\/+/, "");
      const key = `sandbox/${input.bagId}/assets/${cleanRel}`;
      await input.sandboxBucket.put(key, bytes, {
        httpMetadata: {
          contentType: inferMimeType(cleanRel),
        },
      });
    }
    await input.sandboxBucket.put(zipR2Key, zipBytes, {
      httpMetadata: {
        contentType: "application/zip",
      },
    });
  }

  return {
    manifest,
    zipBytes,
    normalizedFiles,
    quarantinedSecrets: allSecrets,
  };
}

function extractBulletItems(text: string, keywords: string[]): string[] {
  if (!text) return [];
  const sentences = text
    .split(/(?<=[.!?])\s+|\n+/)
    .map((s) => s.replace(/^[-*•]\s*/, "").trim())
    .filter((s) => s.length >= 12 && s.length <= 220);

  const matched = sentences.filter((s) => {
    const lower = s.toLowerCase();
    return keywords.some((kw) => lower.includes(kw));
  });

  return matched.slice(0, 4);
}

/**
 * Cloudflare Queue consumer entry point for async bag compilation.
 */
export async function processCompileQueueMessage(
  msg: CompileQueueMessage,
  env: Env,
  fetchImpl: typeof fetch = fetch
): Promise<BrandKitManifest> {
  const bag = await env.DB.prepare(
    `SELECT id, client_name, agency_name, status, version, manifest_json, zip_r2_key, source_urls_json, notes_text, created_at, updated_at
     FROM bags WHERE id = ? LIMIT 1`
  )
    .bind(msg.bag_id)
    .first<BagRecord>();

  if (!bag) {
    throw new Error(`Bag not found for compile queue message: ${msg.bag_id}`);
  }

  await env.DB.prepare(`UPDATE bags SET status = 'compiling', updated_at = ? WHERE id = ?`)
    .bind(new Date().toISOString(), bag.id)
    .run();

  try {
    const rawFiles: RawInputFile[] = [];
    for (const r2Key of msg.r2_keys) {
      const obj = await env.DROPBAG_RAW.get(r2Key);
      if (!obj) continue;
      const buf = await obj.arrayBuffer();
      const fileName = (r2Key.split("/").pop() ?? "upload.bin").replace(/^[a-f0-9-]{36}_/, "");
      rawFiles.push({
        name: fileName,
        mime_type: obj.httpMetadata?.contentType,
        bytes: new Uint8Array(buf),
      });
    }

    const previousManifest = bag.manifest_json
      ? (JSON.parse(bag.manifest_json) as BrandKitManifest)
      : null;

    // Load previously compiled sandbox assets when compiling v2
    const previousFiles: Record<string, Uint8Array> = {};
    if (previousManifest) {
      for (const asset of previousManifest.assets) {
        if (asset.duplicate_of) continue;
        const rel = asset.normalized_path.replace(/^\/+/, "");
        const prevObj = await env.DROPBAG_SANDBOX.get(`sandbox/${bag.id}/assets/${rel}`);
        if (prevObj) {
          previousFiles[asset.normalized_path] = new Uint8Array(await prevObj.arrayBuffer());
        }
      }
    }

    const { manifest } = await compileBagFromInputs({
      bagId: bag.id,
      clientName: bag.client_name,
      agencyName: bag.agency_name,
      rawFiles,
      urls: msg.urls,
      notesText: msg.notes_text ?? bag.notes_text ?? "",
      previousManifest,
      previousFiles,
      patchGapId: msg.patch_gap_id,
      env,
      db: env.DB,
      sandboxBucket: env.DROPBAG_SANDBOX,
      fetchImpl,
    });

    const updatedAt = new Date().toISOString();
    await env.DB.prepare(
      `UPDATE bags
       SET status = 'compiled', version = ?, manifest_json = ?, zip_r2_key = ?, updated_at = ?
       WHERE id = ?`
    )
      .bind(manifest.version, JSON.stringify(manifest), manifest.zip_r2_key, updatedAt, bag.id)
      .run();

    return manifest;
  } catch (err) {
    await env.DB.prepare(`UPDATE bags SET status = 'failed', updated_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), bag.id)
      .run();
    throw err;
  }
}
