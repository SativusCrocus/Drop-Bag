![DropBag | From client intake through Cloudflare storage and compilation to web, ZIP and MCP](docs/flow.svg)

# DropBag

Collect a client's logos, links and creative brief through one upload link. DropBag turns the submission into a reusable brand kit with source-linked colours, typography, organised files and a list of missing assets.

[**Explore the sample kit**](fixtures/kestrel_roasters_manifest.json) · [Compiler](src/compiler.ts) · [API routes](src/index.ts) · [Tests](tests/dropbag.test.ts)

## Try the interface

![DropBag desktop interface](docs/desktop.webp)

[Mobile preview](docs/mobile.webp)

From the repository root, run `python3 -m http.server 8000 --bind 127.0.0.1 --directory web` and open [localhost:8000](http://localhost:8000). Choose **View sample kit** to explore Kestrel Roasters. Static preview needs no keys. Creating links, uploading, compiling and checkout require a configured Worker.

## How a handoff works

1. **Create** a bag. Save the owner token privately. Give the client the drop link and the design team the kit link.
2. **Collect** files through signed R2 PUTs. The Worker records job state in D1 and queues the object keys, links and brief.
3. **Compile** the submission. The [compiler](src/compiler.ts) unpacks archives, compares SHA-256 hashes, normalises names and assembles a manifest. Source precedence runs from brand guidelines through SVG and website CSS to raster or copy.
4. **Review** the kit. Copy colours, inspect sources or download the ZIP. For a missing item, the uploader can submit a targeted update with the original drop link.

| Access | Entry point | Purpose |
| --- | --- | --- |
| Client | `/d/:drop_token` | Upload and submit |
| Team | `/k/:kit_token` | Read manifest and download ZIP |
| Agent | `/mcp/:bag_id` | Send kit token as Bearer credential |
| Owner | `/api/owner/:owner_token/rotate` | Rotate access with a POST request |

The [MCP server](src/mcp.ts) exposes `get_brand_tokens`, `get_project_brief`, `list_verified_assets` and `get_asset_url`. Configure the host and origin allowlists for your client.

## Development

Use Node.js 22 and npm. The test suite runs without a Cloudflare account.

```sh
npm ci
npm run typecheck
npm test
```

### Run the Worker

Install Wrangler 4 on your PATH. Work from a local copy of [wrangler.toml](wrangler.toml) and replace placeholder IDs and origins before deployment.

- Set `APP_ORIGIN` to the browser origin, e.g. `http://localhost:8787`. Configure a separate sandbox origin, D1, both R2 buckets and the compile and dead-letter queues.
- Put a base64-encoded 32-byte `ENCRYPTION_KEY` in ignored `.dev.vars`. Use Wrangler secrets for deployed values. Set R2 signing credentials for uploads and allow PUT with Content-Type from the app origin in the raw bucket's CORS policy. Signed uploads contact the configured R2 account. Ensure the queue reads the same bucket.
- Configure matching Turnstile site and secret keys for protected intake. Replace the test site key before launch. Transcription and Stripe need their own credentials and real price IDs.
- Run `npm run db:migrate:local`, then `npm run dev`. Check `/api/health` and test with disposable files. Apply remote migrations separately when deploying.

## Data handling

Treat capability URLs as passwords. Redact paths in logs and keep owner tokens out of shared documents. [Secret detection](src/quarantine.ts) is heuristic. Raw files and queue messages can contain sensitive input. Set retention policies, restrict access and keep credentials out of briefs. Review archive expansion limits, outbound URL controls, rate limits and sandbox isolation before accepting public uploads.

The [fixture](fixtures/kestrel_roasters_manifest.json) illustrates the output format. Its example URLs are illustrative. Cloud services and payments require separate integration testing.
