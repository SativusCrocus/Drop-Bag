export type TokenType = "drop_token" | "kit_token" | "owner_token";

export type BagStatus = "awaiting_drop" | "compiling" | "compiled" | "failed";

export type AssetCategory =
  | "01-logos-vector"
  | "02-logos-raster"
  | "03-brand-docs"
  | "04-media"
  | "05-brief-and-transcript";

export type TokenSourceType =
  | "brand_guidelines_pdf"
  | "vector_svg"
  | "website_css"
  | "raster_or_copy";

export interface SourcePointerOverride {
  value: string;
  source_type: TokenSourceType;
  source_pointer: string;
}

export interface ReconciledToken {
  name: string;
  role: string;
  value: string;
  source_type: TokenSourceType;
  source_pointer: string;
  confidence: number;
  overridden_sources: SourcePointerOverride[];
}

export interface VerifiedAsset {
  id: string;
  original_name: string;
  normalized_path: string;
  category: AssetCategory;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  is_vector: boolean;
  width_px?: number;
  height_px?: number;
  dpi?: number;
  extracted_colors?: string[];
  extracted_fonts?: string[];
  duplicate_of?: string;
}

export interface BrandGap {
  id: string;
  severity: "critical" | "recommended";
  category: AssetCategory;
  title: string;
  reason: string;
  expected_formats: string[];
  patch_url: string;
  resolved: boolean;
}

export interface WebsiteCrawlResult {
  url: string;
  title?: string;
  meta_description?: string;
  headlines: string[];
  css_custom_properties: Record<string, string>;
  hex_colors: string[];
  web_fonts: string[];
  og_image?: string;
  favicon?: string;
}

export interface VoiceTranscriptResult {
  provider: "deepgram-nova-3" | "assemblyai" | "local-fallback";
  duration_seconds: number;
  language: string;
  transcript_text: string;
  redacted_secret_count: number;
  source_file: string;
}

export interface ProjectBrief {
  client_name: string;
  summary: string;
  objectives: string[];
  target_audience: string[];
  deliverables: string[];
  tone_and_voice: string[];
  constraints: string[];
  website_headlines: string[];
  voice_transcript_excerpt?: string;
}

export interface QuarantineSummary {
  total_intercepted: number;
  secret_types: string[];
  drawer_expires_in_hours: number;
  drawer_access_scope: "owner_token_only";
}

export interface BrandKitManifest {
  schema_version: "1.0.0";
  bag_id: string;
  version: number;
  compiled_at: string;
  client_name: string;
  agency_name: string;
  brand_tokens: {
    colors: ReconciledToken[];
    typography: ReconciledToken[];
    source_precedence: TokenSourceType[];
  };
  project_brief: ProjectBrief;
  assets: VerifiedAsset[];
  deduplicated_count: number;
  website_crawls: WebsiteCrawlResult[];
  voice_transcripts: VoiceTranscriptResult[];
  gaps: BrandGap[];
  quarantine_summary: QuarantineSummary;
  zip_r2_key: string;
  mcp_endpoint: string;
}

export interface BagRecord {
  id: string;
  client_name: string;
  agency_name: string;
  status: BagStatus;
  version: number;
  manifest_json: string | null;
  zip_r2_key: string | null;
  source_urls_json: string;
  notes_text: string;
  created_at: string;
  updated_at: string;
}

export interface CapabilityTokenRecord {
  id: string;
  bag_id: string;
  token_type: TokenType;
  token_hash: string;
  token_prefix: string;
  pin_hash: string | null;
  rotated_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface QuarantinedSecretRecord {
  id: string;
  bag_id: string;
  secret_type: string;
  label: string;
  source_file: string;
  redaction_placeholder: string;
  ciphertext_b64: string;
  iv_b64: string;
  entropy_score: number;
  created_at: string;
  expires_at: string;
  burned_at: string | null;
}

export interface CompileQueueMessage {
  bag_id: string;
  r2_keys: string[];
  urls: string[];
  notes_text?: string;
  patch_gap_id?: string;
  enqueued_at: string;
}

export interface Env {
  ASSETS?: Fetcher;
  DB: D1Database;
  DROPBAG_RAW: R2Bucket;
  DROPBAG_SANDBOX: R2Bucket;
  COMPILE_QUEUE: Queue<CompileQueueMessage>;
  APP_ORIGIN: string;
  SANDBOX_ORIGIN: string;
  ALLOWED_MCP_HOSTS: string;
  ALLOWED_MCP_ORIGINS: string;
  TURNSTILE_SITE_KEY: string;
  TURNSTILE_SECRET_KEY?: string;
  ENCRYPTION_KEY: string;
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  DEEPGRAM_API_KEY?: string;
  ASSEMBLYAI_API_KEY?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_PRICE_PRO: string;
  STRIPE_PRICE_STUDIO: string;
}
