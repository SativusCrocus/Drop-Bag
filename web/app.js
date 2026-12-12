const SECRET_PREVIEW_PATTERNS = [
  {
    name: "Stripe Key",
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  },
  {
    name: "Shopify Token",
    regex: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{16,64}\b/g,
  },
  { name: "AWS Access Key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: "Bearer Token", regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*\b/g },
  {
    name: "CMS/Admin Password",
    regex:
      /(?:shopify|wordpress|wp[-_ ]?admin|wp[-_ ]?pass|password)\s*[:=]\s*[^\s"'`,;]{6,}/gi,
  },
];

function detectSecretsPreview(text) {
  const hits = [];
  for (const rule of SECRET_PREVIEW_PATTERNS) {
    const matches = text.match(rule.regex);
    if (matches) {
      hits.push(`${matches.length}x ${rule.name}`);
    }
  }
  return hits;
}

// View Routing (/, /d/:drop_token, /k/:kit_token)
const $ = (s) => document.querySelector(s),
  page = $("#page"),
  dialog = $("dialog"),
  panel = $("#panel");
const esc = (s) =>
  String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
let timer;
function notice(message) {
  const el = dialog.open ? $("#error") : $("#notice");
  el.textContent = message;
  if (!dialog.open) {
    clearTimeout(timer);
    timer = setTimeout(() => (el.textContent = ""), 5000);
  }
}
async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    notice("Copied to clipboard");
  } catch {
    prompt("Copy this value", value);
  }
}
async function api(url, body, pin) {
  const r = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: {
      ...(pin ? { "X-DropBag-Pin": pin } : {}),
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  if (!r.headers.get("content-type")?.includes("application/json"))
    throw Error("This action needs a running DropBag Worker.");
  const data = await r.json();
  if (!r.ok) throw Error((data.error || "Request failed").replaceAll("_", " "));
  return data;
}
async function busy(button, action) {
  button.disabled = true;
  try {
    await action();
  } catch (error) {
    notice(error.message);
  } finally {
    button.disabled = false;
  }
}
$("#close").onclick = () => dialog.close();
dialog.onclose = () => panel.replaceChildren();
function modal(title, markup) {
  $("#title").textContent = title;
  panel.innerHTML =
    markup + '<div role="status" id="error" class="error"></div>';
  if (!dialog.open) dialog.showModal();
}
const pinField =
  '<label>Access PIN (optional)<input type="password" inputmode="numeric" pattern="[0-9]{4}" maxlength="4" placeholder="4 digits" name="pin" autocomplete="off"></label>';
document.querySelectorAll("[data-create]").forEach(
  (btn) =>
    (btn.onclick = () => {
      modal(
        "Create a bag",
        '<form><label>Client name<input name="client" maxlength="120" placeholder="New Client"></label>' +
          pinField +
          '<button class="primary">Create links →</button></form>',
      );
      $("dialog form").onsubmit = (e) => {
        e.preventDefault();
        const form = e.target;
        busy(form.querySelector("button"), async () => {
          const s = await api("/api/bags", {
            client_name: form.client.value,
            pin: form.pin.value,
          });
          const drop =
              location.origin + "/d/" + encodeURIComponent(s.tokens.drop_token),
            kit =
              location.origin + "/k/" + encodeURIComponent(s.tokens.kit_token);
          modal(
            "Your bag is ready",
            "<p>Save your owner token before closing. Keep it private. " +
              (s.pin_protected ? "Send the PIN separately." : "") +
              '</p><div id="links"></div>',
          );
          for (const [label, value] of [
            ["Client upload", drop],
            ["Team kit", kit],
            ["Owner token", s.tokens.owner_token],
          ]) {
            const row = document.createElement("div");
            row.className = "row";
            const b = document.createElement("button");
            b.textContent = "Copy " + label.toLowerCase();
            b.onclick = () => copy(value);
            row.append(b);
            if (value !== s.tokens.owner_token) {
              const a = document.createElement("a");
              a.href = value;
              a.target = "_blank";
              a.rel = "noopener";
              a.textContent = "Open →";
              row.append(a);
            }
            const field = document.createElement("input");
            field.readOnly = true;
            field.value = value;
            field.type = value === s.tokens.owner_token ? "password" : "text";
            field.setAttribute("aria-label", label);
            $("#links").append(row, field);
          }
        });
      };
    }),
);
document.querySelectorAll("[data-plan]").forEach(
  (b) =>
    (b.onclick = () =>
      busy(b, async () => {
        const data = await api("/api/billing/checkout", {
          plan: b.dataset.plan,
        });
        if (
          data.mode === "preview" ||
          new URL(data.checkout_url).origin !== "https://checkout.stripe.com"
        )
          throw Error("Checkout is not configured.");
        location.assign(data.checkout_url);
      })),
);
function patch(id) {
  modal(
    "Request a missing asset",
    '<p>Enter your original client upload link to add this item. The kit link only gives read access.</p><form><label>Client upload link<input type="url" required name="link"></label><button class="primary">Continue →</button></form>',
  );
  $("dialog form").onsubmit = (e) => {
    e.preventDefault();
    const url = new URL(e.target.link.value);
    if (url.origin !== location.origin || !/^\/d\/[\w-]+$/.test(url.pathname))
      return notice("Use an upload link from this site.");
    location.assign(url.pathname + "?patch=" + encodeURIComponent(id));
  };
}
function section(title, content) {
  return "<article><h3>" + title + "</h3>" + content + "</article>";
}
async function kit(token, pin = "") {
  const base = "/api/kit/" + encodeURIComponent(token);
  const data = token
    ? await api(base + "/manifest", null, pin)
    : { manifest: await api("/sample.json") };
  const m = data.manifest;
  if (!m) {
    page.innerHTML =
      "<article><small>Brand kit</small><h2>" +
      esc(data.status.replaceAll("_", " ")) +
      '</h2><p>Check again after the client submits their assets and compilation finishes.</p><button id="refresh">Refresh status</button></article>';
    $("#refresh").onclick = () => busy($("#refresh"), () => kit(token, pin));
    return;
  }
  const { colors, typography } = m.brand_tokens,
    gaps = m.gaps.filter((g) => !g.resolved);
  page.innerHTML =
    "<small>" +
    (token ? "Brand kit" : "Sample kit") +
    " · V" +
    esc(m.version) +
    "</small><h2>" +
    esc(m.client_name) +
    "</h2><p>" +
    esc(m.agency_name) +
    '</p><div class="actions">' +
    (token
      ? '<button class="primary" id="zip">Download ZIP ↓</button><button id="share">Copy kit link</button><button id="mcp">Copy MCP command</button>'
      : '<button id="example">Download sample JSON ↓</button>') +
    '</div><div class="grid">' +
    section(
      "Colour palette",
      colors
        .map(
          (c, i) =>
            '<button class="swatch" data-colour="' +
            i +
            '"><span></span>' +
            esc(c.value) +
            " · " +
            esc(c.name) +
            ' · Copy</button><div class="hint">' +
            esc(c.source_pointer) +
            "</div>",
        )
        .join("") || "No colours found",
    ) +
    section(
      "Typography",
      typography
        .map(
          (t) =>
            "<h3>" +
            esc(t.value) +
            "</h3><p>" +
            esc(t.role) +
            '</p><div class="hint">' +
            esc(t.source_pointer) +
            "</div>",
        )
        .join("") || "No fonts found",
    ) +
    section(
      "Project brief",
      "<p>" +
        esc(m.project_brief.summary) +
        "</p><ul>" +
        m.project_brief.objectives
          .map((o) => "<li>" + esc(o) + "</li>")
          .join("") +
        "</ul>",
    ) +
    section(
      "Assets · " + m.assets.length,
      m.assets
        .map((a) => "<code>" + esc(a.normalized_path) + "</code>")
        .join(""),
    ) +
    section(
      "Missing items · " + gaps.length,
      gaps
        .map(
          (g, i) =>
            "<h3>" +
            esc(g.title) +
            "</h3><p>" +
            esc(g.reason) +
            "</p>" +
            (token
              ? '<button data-gap="' + i + '">Add missing item</button>'
              : ""),
        )
        .join("") || "No open requests",
    ) +
    section(
      "Intake review",
      "<p>" +
        esc(m.quarantine_summary.total_intercepted) +
        " potential secrets detected. Review files before sharing.</p>",
    ) +
    "</div>";
  document.querySelectorAll("[data-colour]").forEach((b) => {
    const value = colors[b.dataset.colour].value;
    if (/^#[a-f\d]{3,8}$/i.test(value))
      b.firstChild.style.backgroundColor = value;
    b.onclick = () => copy(value);
  });
  document
    .querySelectorAll("[data-gap]")
    .forEach((b) => (b.onclick = () => patch(gaps[b.dataset.gap].id)));
  if (!token) {
    $("#example").onclick = () =>
      download(new Blob([JSON.stringify(m, null, 2)]), "kestrel.json");
    return;
  }
  $("#share").onclick = () => copy(location.origin + location.pathname);
  $("#mcp").onclick = () => {
    if (pin) return notice("Use a kit without PIN protection for MCP access.");
    if (confirm("This command includes your private kit token. Copy it?"))
      copy(
        "claude mcp add --transport http dropbag " +
          location.origin +
          "/mcp/" +
          encodeURIComponent(m.bag_id) +
          ' --header "Authorization: Bearer ' +
          token +
          '"',
      );
  };
  $("#zip").onclick = () =>
    busy($("#zip"), async () => {
      const r = await fetch(base + "/zip", {
        headers: { "X-DropBag-Pin": pin },
      });
      if (!r.ok) throw Error("ZIP unavailable. Refresh the kit and try again.");
      download(await r.blob(), "brand-kit.zip");
    });
}
function download(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
// Each presign and final submit needs a fresh, single-use Turnstile response.
async function challenge(sitekey) {
  if (!sitekey) return;
  if (!window.turnstile)
    await new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src =
        "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.onload = resolve;
      script.onerror = () => reject(Error("Verification unavailable"));
      document.head.append(script);
    });
  let widget;
  try {
    return await new Promise((resolve, reject) => {
      const fail = () => reject(Error("Verification failed. Please retry."));
      widget = turnstile.render("#challenge", {
        sitekey,
        callback: resolve,
        "error-callback": fail,
        "timeout-callback": fail,
        "expired-callback": fail,
        size: "flexible",
      });
    });
  } finally {
    if (widget !== undefined) turnstile.remove(widget);
  }
}
function intake(token, id) {
  const base = "/api/drop/" + encodeURIComponent(token);
  page.innerHTML =
    '<article class="narrow"><small>Client upload</small><h2>Share your assets.</h2><p>' +
    (id
      ? "Requested update · " + esc(id)
      : "Add files, links or a brief. Leave out passwords and access keys.") +
    '</p><form><fieldset><label id="zone">＋ Choose files or drop here<input multiple type="file" id="files"></label><div id="list"></div><label>Website links<textarea name="urls" placeholder="One https:// link per line"></textarea></label><label>Project brief<textarea name="notes" rows="4" maxlength="20000" placeholder="What are we creating together?"></textarea></label><p id="warning" class="error"></p><button type="button" id="record">● Record voice brief</button>' +
    pinField +
    '<button class="primary" id="submit">Submit assets →</button></fieldset><div id="challenge"></div><p role="status" id="progress"></p></form></article>';
  const form = $("main form"),
    zone = $("#zone"),
    record = $("#record"),
    files = [],
    progress = $("#progress");
  function add(items) {
    files.push(...items);
    $("#list").replaceChildren();
    files.forEach((f, i) => {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent =
        "× Remove " + f.name + " · " + Math.ceil(f.size / 1024) + " KB";
      b.onclick = () => {
        files.splice(i, 1);
        add([]);
      };
      $("#list").append(b);
    });
  }
  $("#files").onchange = (e) => {
    add(e.target.files);
    e.target.value = "";
  };
  zone.ondragover = (e) => {
    e.preventDefault();
    zone.classList.add("over");
  };
  zone.ondragleave = () => zone.classList.remove("over");
  zone.ondrop = (e) => {
    e.preventDefault();
    zone.classList.remove("over");
    add(e.dataTransfer.files);
  };
  form.notes.oninput = () =>
    ($("#warning").textContent = detectSecretsPreview(form.notes.value).length
      ? "Possible credentials detected. Remove them before submitting."
      : "");
  let recorder, stopTimer;
  record.onclick = async () => {
    if (recorder) {
      recorder.stop();
      return;
    }
    let stream;
    record.disabled = true;
    $("#submit").disabled = true;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recorder = new MediaRecorder(stream);
      const chunks = [];
      recorder.ondataavailable = (e) => chunks.push(e.data);
      recorder.onstop = () => {
        clearTimeout(stopTimer);
        stream.getTracks().forEach((t) => t.stop());
        const type = recorder.mimeType.split(";")[0];
        add([
          new File(
            chunks,
            "brief-" +
              Date.now() +
              "." +
              (type.includes("mp4") ? "m4a" : "webm"),
            { type },
          ),
        ]);
        recorder = null;
        record.textContent = "● Record voice brief";
        $("#submit").disabled = false;
      };
      recorder.start();
      record.textContent = "■ Stop recording · 2 min max";
      stopTimer = setTimeout(() => recorder?.stop(), 120000);
    } catch {
      stream?.getTracks().forEach((t) => t.stop());
      recorder = null;
      notice("Microphone unavailable. You can attach an audio file.");
      $("#submit").disabled = false;
    } finally {
      record.disabled = false;
    }
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const fields = $("fieldset");
    if (fields.disabled || $("#submit").disabled) return;
    fields.disabled = true;
    try {
      const urls = form.urls.value
        .split(/\n/)
        .map((x) => x.trim())
        .filter(Boolean);
      const notes_text = form.notes.value.trim(),
        pin = form.pin.value;
      if (!files.length && !urls.length && !notes_text)
        throw Error("Add a file, link or brief first.");
      if (urls.some((x) => !/^https?:\/\/\S+$/i.test(x) || !URL.canParse(x)))
        throw Error("Use one full HTTP or HTTPS address per line.");
      if (detectSecretsPreview(notes_text).length)
        throw Error("Remove possible credentials from your brief.");
      if (files.some((f) => !f.size || f.size > 100 * 1024 * 1024))
        throw Error("Files must be non-empty and at most 100 MB each.");
      const { siteKey } = await api("/api/intake-config");
      const r2_keys = [];
      for (const file of files) {
        progress.textContent =
          "Uploading " + (r2_keys.length + 1) + " of " + files.length;
        const signed = await api(
          base + "/presign",
          {
            filename: file.name,
            content_type: file.type || "application/octet-stream",
            content_length: file.size,
            turnstile_token: await challenge(siteKey),
          },
          pin,
        );
        const r = await fetch(signed.url, {
          method: "PUT",
          headers: { "Content-Type": signed.required_headers["Content-Type"] },
          body: file,
          credentials: "omit",
          redirect: "error",
        });
        if (!r.ok) throw Error("Upload failed for " + file.name);
        r2_keys.push(signed.key);
      }
      progress.textContent = "Submitting…";
      await api(
        base + "/submit",
        {
          urls,
          r2_keys,
          notes_text,
          patch_gap_id: id || undefined,
          turnstile_token: await challenge(siteKey),
        },
        pin,
      );
      form.replaceWith(
        Object.assign(document.createElement("h3"), {
          textContent:
            "Submission queued. Your team can check the kit link for updates.",
        }),
      );
    } catch (err) {
      progress.textContent = err.message;
      fields.disabled = false;
    }
  };
}
async function route() {
  const match = location.pathname.match(/^\/([dk])\/([\w-]+)$/);
  const id = new URLSearchParams(location.search).get("patch");
  const sample = !match && location.hash === "#sample";
  $("#home").hidden = !!match || sample;
  page.hidden = !$("#home").hidden;
  if (!match && !sample) {
    if (id) patch(id);
    if (["#workflow", "#pricing"].includes(location.hash))
      $(location.hash).scrollIntoView();
    return;
  }
  scrollTo(0, 0);
  if (match?.[1] === "d") return intake(match[2], id);
  page.textContent = "Loading kit…";
  try {
    await kit(match?.[2]);
  } catch (err) {
    if (err.message === "pin required") {
      page.innerHTML =
        '<article class="narrow"><h2>Unlock kit</h2><form>' +
        pinField
          .replace(" (optional)", "")
          .replace("<input", "<input required") +
        "<button>Unlock</button></form></article>";
      $("#page form").onsubmit = (e) => {
        e.preventDefault();
        busy(e.target.querySelector("button"), () =>
          kit(match[2], e.target.pin.value),
        );
      };
    } else page.textContent = "Unable to open kit. " + err.message;
  }
}
window.addEventListener("hashchange", () => {
  if (location.pathname === "/") route();
});
route();
