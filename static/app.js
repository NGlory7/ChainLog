"use strict";

// ChainLog v2 paneli.
// - Sunucu yalnızca şifreli veri döndürür; çözme bu sekmede WebCrypto ile yapılır.
// - Denetçi özel anahtarı dışa aktarılamaz (extractable=false) CryptoKey olarak bellekte tutulur,
//   hiçbir zaman sunucuya veya depolamaya yazılmaz.

const TOKEN_KEY = "chainlog.token";
const enc = new TextEncoder();
const dec = new TextDecoder();

const state = {
  role: null,
  demo: false,
  info: null,
  blocks: [],
  pending: [],
  verification: null,
  checkpoint: null,
  auditorKey: null, // { priv: CryptoKey, publicRaw: Uint8Array, kid }
  decrypted: {}, // { seq: {ok, log|error} }
};

const CHECK_LABELS = {
  sequence: "Sıra / Seq",
  previous_hash_link: "Zincir Bağı",
  record_hashes: "Kayıt Özeti",
  record_signatures: "Kayıt İmzası",
  merkle_root: "Merkle",
  block_hash: "Blok Özeti",
  block_signature: "Blok İmzası",
  timestamps: "Zaman",
};
const RANK = { ingestor: 0, auditor: 1, admin: 2 };

const $ = (sel) => document.querySelector(sel);
const show = (el, on = true) => el.classList.toggle("hidden", !on);

function escapeHtml(v) {
  return String(v)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function shortHash(h, n = 14) {
  if (!h) return "-";
  return h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-8)}` : h;
}

function toast(msg, isError = false) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.toggle("toast-error", isError);
  show(el);
  clearTimeout(toast.t);
  toast.t = setTimeout(() => show(el, false), 4200);
}

// --- API ---

async function api(url, options = {}) {
  const token = sessionStorage.getItem(TOKEN_KEY);
  const res = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token || ""}` },
    credentials: "omit",
    cache: "no-store",
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    logout();
    throw new Error("Oturum geçersiz; tekrar giriş yapın.");
  }
  if (!res.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join("; ") : data.detail;
    throw new Error(detail || `İstek hatası (${res.status})`);
  }
  return data;
}

const can = (role) => state.role && RANK[state.role] >= RANK[role];

// --- Base64 / bayt yardımcıları ---

function b64d(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function hexToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(b) {
  return Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// --- Kripto (chainlog/crypto.py ile birebir uyumlu) ---

async function unlockAuditorKey(file, passphrase) {
  if (file.type !== "chainlog-auditor-key" || file.kty !== "X25519") throw new Error("Bu bir ChainLog denetçi anahtarı değil.");
  const w = file.wrapped_private;
  if (w.kdf !== "pbkdf2-sha256") throw new Error(`Desteklenmeyen KDF: ${w.kdf}`);
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  const kek = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: b64d(w.salt_b64), iterations: w.iterations },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
  let pkcs8;
  try {
    pkcs8 = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64d(w.nonce_b64), additionalData: enc.encode("chainlog/v2/auditor-key") },
      kek, b64d(w.ct_b64)
    );
  } catch {
    throw new Error("Parola yanlış veya anahtar dosyası kurcalanmış.");
  }
  let priv;
  try {
    priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, ["deriveBits"]);
  } catch {
    throw new Error("Bu tarayıcı WebCrypto X25519 desteklemiyor (güncel Chrome/Edge/Firefox/Safari gerekir). Çevrimdışı çözme için: python -m chainlog decrypt");
  }
  return { priv, publicRaw: b64d(file.public_b64), kid: file.kid };
}

function unpad(buf) {
  const b = new Uint8Array(buf);
  let i = b.length - 1;
  while (i >= 0 && b[i] === 0) i--;
  if (i < 0 || b[i] !== 0x80) throw new Error("Geçersiz dolgu");
  return b.slice(0, i);
}

async function decryptRecord(rec) {
  const k = state.auditorKey;
  if (rec.kid !== k.kid) throw new Error(`Bu kayıt başka bir denetçi anahtarına (kid ${rec.kid}) şifrelenmiş.`);
  const epkRaw = b64d(rec.epk_b64);
  const epk = await crypto.subtle.importKey("raw", epkRaw, { name: "X25519" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: epk }, k.priv, 256);
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const aes = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: concat(epkRaw, k.publicRaw), info: enc.encode("chainlog/v2/record") },
    ikm, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
  // v2: sunucu şifreledi (global seq'e bağlı); v3: agent KAYNAKTA şifreledi (agent sırasına bağlı)
  const aad = rec.v === 3
    ? enc.encode(`chainlog/v3/agent|${rec.agent_id}|${rec.agent_seq}|${rec.kid}`)
    : enc.encode(`chainlog/v2|${rec.seq}|${rec.ingested_at}|${rec.kid}`);
  let pt;
  try {
    pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64d(rec.nonce_b64), additionalData: aad }, aes, b64d(rec.ct_b64));
  } catch {
    throw new Error("AES-GCM doğrulaması başarısız: şifreli veri veya üstveri kurcalanmış.");
  }
  return JSON.parse(dec.decode(unpad(pt)));
}

// RFC 9162 kapsama kanıtı doğrulaması (sunucunun "valid" cevabına güvenmeden)
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
async function verifyInclusion(recordHashHex, index, size, proofHex, rootHex) {
  if (index >= size) return false;
  let fn = index, sn = size - 1;
  let r = await sha256(concat(new Uint8Array([0]), hexToBytes(recordHashHex)));
  for (const pHex of proofHex) {
    const p = hexToBytes(pHex);
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = await sha256(concat(new Uint8Array([1]), p, r));
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
      }
    } else {
      r = await sha256(concat(new Uint8Array([1]), r, p));
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && bytesToHex(r) === rootHex;
}

// --- Oturum ---

function logout() {
  sessionStorage.removeItem(TOKEN_KEY);
  state.role = null;
  state.auditorKey = null;
  state.decrypted = {};
  show($("#app"), false);
  show($("#login-card"));
  for (const id of ["#btn-verify", "#btn-restore", "#btn-reset", "#btn-logout", "#role-badge", "#demo-badge"]) show($(id), false);
}

async function start() {
  if (!sessionStorage.getItem(TOKEN_KEY)) return logout();
  const who = await api("/api/whoami");
  state.role = who.role;
  state.demo = who.demo;

  show($("#login-card"), false);
  show($("#app"));
  $("#role-badge").textContent = `Rol: ${state.role}`;
  show($("#role-badge"));
  show($("#btn-logout"));
  show($("#demo-badge"), state.demo);
  show($("#btn-verify"), can("auditor"));
  show($("#btn-seal"), can("admin"));
  show($("#btn-seed"), can("admin") && state.demo);
  show($("#btn-reset"), can("admin") && state.demo);
  show($("#tamper-card"), can("admin") && state.demo);
  document.querySelectorAll(".auditor-only").forEach((el) => show(el, can("auditor")));
  show($("#integrity-banner"), can("auditor"));
  if (can("auditor")) await loadAll();
}

async function loadAll() {
  const [info, chain, cp] = await Promise.all([
    state.info ? Promise.resolve(state.info) : api("/api/info"),
    api("/api/chain"),
    api("/api/checkpoint").catch(() => null),
  ]);
  state.info = info;
  state.blocks = chain.blocks;
  state.pending = chain.pending;
  state.verification = chain.verification;
  state.checkpoint = cp;
  state.decrypted = {}; // Eski çözme sonuçları asla yeni (belki kurcalanmış) veriyle karışmaz.

  $("#auditor-kid").textContent = info.auditor_kid;
  $("#signing-pub").textContent = info.signing_public_b64;
  $("#cp-view").textContent = cp ? JSON.stringify(cp, null, 2) : "Checkpoint yok!";

  renderBanner();
  renderTamperSelector();
  renderChain();
}

// --- Çizim ---

function renderBanner() {
  const v = state.verification;
  const banner = $("#integrity-banner");
  $("#stat-blocks").textContent = v.total_blocks;
  $("#stat-sealed").textContent = v.sealed_records;
  $("#stat-pending").textContent = v.pending_records;
  $("#stat-cp").textContent = v.checkpoint_ok ? "✓" : "✕";

  banner.classList.toggle("banner-ok", v.valid);
  banner.classList.toggle("banner-danger", !v.valid);
  const restorable = state.demo && can("admin") && !v.valid;
  show($("#btn-restore"), restorable);
  show($("#btn-restore-inline"), restorable);
  show($("#issues-panel"), !v.valid);

  if (v.valid) {
    $("#banner-title").textContent = "DEFTER SAĞLAM — diskteki tüm imzalar, özetler ve sıra doğrulandı";
    $("#banner-desc").textContent = `Son doğrulama: ${v.checked_at}`;
  } else {
    $("#banner-title").textContent = `KURCALAMA TESPİT EDİLDİ — ${v.issues.length} ihlal`;
    $("#banner-desc").textContent = "Mühürleme kilitlendi (fail-closed). Yeni loglar kanıtı bozmadan sona eklenmeye devam eder.";
    $("#issues-list").innerHTML = v.issues
      .map((i) => {
        const where = i.block_index !== null && i.block_index !== undefined ? `Blok #${i.block_index}` : i.scope;
        return `<li><strong>[${escapeHtml(where)} · ${escapeHtml(CHECK_LABELS[i.check] || i.check)}]</strong> ${escapeHtml(i.detail)}</li>`;
      })
      .join("");
  }
}

function renderTamperSelector() {
  const sel = $("#tamper-block");
  const prev = sel.value;
  const blocks = state.blocks.filter((b) => b.header.index > 0);
  sel.innerHTML = blocks.length
    ? blocks.map((b) => `<option value="${b.header.index}">Blok #${b.header.index} (${b.records.length} kayıt)</option>`).join("")
    : `<option value="">Önce blok mühürleyin</option>`;
  if (blocks.some((b) => String(b.header.index) === prev)) sel.value = prev;
}

function recordHtml(rec, blockIndex) {
  const d = state.decrypted[rec.seq];
  let body = "";
  if (d) {
    body = d.ok
      ? `<div class="decrypted-box"><strong>✓ Doğrulandı ve bu tarayıcıda çözüldü</strong><pre>${escapeHtml(JSON.stringify(d.log, null, 2))}</pre></div>`
      : `<div class="decrypted-box decrypt-error"><strong>✕ Çözülemedi:</strong> ${escapeHtml(d.error)}</div>`;
  }
  const proofBtn = blockIndex === null
    ? ""
    : `<button class="btn btn-ghost btn-sm" data-proof-block="${blockIndex}" data-proof-seq="${rec.seq}">Merkle Kanıtı</button>`;
  return `
    <div class="record-card">
      <div class="record-top">
        <div class="record-meta">
          <span class="badge badge-cyan">seq ${rec.seq}</span>
          <span>${escapeHtml(rec.ingested_at)}</span>
          <span class="badge badge-amber">kid ${escapeHtml(rec.kid)}</span>
          ${rec.v === 3 ? `<span class="badge badge-green" title="Kaynakta şifrelendi ve agent tarafından imzalandı">agent ${escapeHtml(rec.agent_id)} #${rec.agent_seq}</span>` : ""}
        </div>
        ${proofBtn}
      </div>
      <div class="record-cipher"><strong>Şifreli (${b64d(rec.ct_b64).length} B):</strong> ${escapeHtml(rec.ct_b64.slice(0, 96))}…</div>
      ${body}
    </div>`;
}

function renderChain() {
  const statuses = Object.fromEntries(state.verification.block_statuses.map((s) => [s.block_index, s]));
  const unlocked = !!state.auditorKey;

  $("#pending-container").innerHTML = state.pending.length
    ? `<article class="block-card pending-card ${state.verification.pending_ok ? "" : "block-invalid"}">
         <div class="records-header">
           <span>Mühürlenmemiş Kayıtlar (${state.pending.length}) — her biri alındığı anda imzalandı</span>
           <button class="btn btn-outline btn-sm" data-decrypt="pending" ${unlocked ? "" : "disabled"}>Tarayıcıda Çöz</button>
         </div>
         ${state.pending.map((r) => recordHtml(r, null)).join("")}
       </article>`
    : "";

  $("#chain-container").innerHTML = [...state.blocks]
    .reverse()
    .map((block) => {
      const h = block.header;
      const st = statuses[h.index];
      const ok = st ? st.valid : false;
      const pills = st
        ? Object.entries(st.checks)
            .map(([k, v]) => `<span class="check-pill ${v ? "check-pass" : "check-fail"}">${v ? "✓" : "✕"} ${escapeHtml(CHECK_LABELS[k] || k)}</span>`)
            .join("")
        : "";
      return `
        <article class="block-card ${ok ? "block-valid" : "block-invalid"}">
          <div class="block-top">
            <div class="block-title">
              <span class="block-index">Blok #${h.index}${h.index === 0 ? " (GENESIS)" : ""}</span>
              <span class="badge ${ok ? "badge-green" : "badge-red"}">${ok ? "SAĞLAM" : "BOZUK"}</span>
              <span class="badge badge-cyan">seq ${h.first_seq}–${h.first_seq + h.record_count - 1}</span>
            </div>
            <span class="block-ts">${escapeHtml(h.timestamp)}</span>
          </div>
          <div class="checks-grid">${pills}</div>
          <div class="hash-grid">
            <div class="hash-field"><span>Blok Özeti</span><code title="${escapeHtml(block.block_hash)}">${escapeHtml(shortHash(block.block_hash))}</code></div>
            <div class="hash-field"><span>Önceki Özet</span><code title="${escapeHtml(h.previous_hash)}">${escapeHtml(shortHash(h.previous_hash))}</code></div>
            <div class="hash-field"><span>Merkle Kökü</span><code title="${escapeHtml(h.merkle_root)}">${escapeHtml(shortHash(h.merkle_root))}</code></div>
            <div class="hash-field"><span>Ed25519 İmza</span><code title="${escapeHtml(block.sig_b64)}">${escapeHtml(shortHash(block.sig_b64))}</code></div>
          </div>
          <div class="records-header">
            <span>Şifreli Kayıtlar (${block.records.length})</span>
            ${block.records.length ? `<button class="btn btn-outline btn-sm" data-decrypt="${h.index}" ${unlocked ? "" : "disabled"}>Tarayıcıda Çöz</button>` : ""}
          </div>
          ${block.records.map((r) => recordHtml(r, h.index)).join("") || '<p class="empty-hint">Kayıt yok.</p>'}
        </article>`;
    })
    .join("");
}

// --- Olaylar ---

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  sessionStorage.setItem(TOKEN_KEY, $("#inp-token").value.trim());
  $("#inp-token").value = "";
  try {
    await start();
    toast(`Giriş başarılı (${state.role}).`);
  } catch (err) {
    logout();
    toast(err.message, true);
  }
});

$("#btn-logout").addEventListener("click", logout);

$("#log-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const r = await api("/api/logs", {
      method: "POST",
      body: JSON.stringify({
        source: $("#inp-source").value.trim(),
        level: $("#inp-level").value,
        event_type: $("#inp-event").value.trim(),
        actor: $("#inp-actor").value.trim(),
        message: $("#inp-message").value.trim(),
        metadata: { ui_submitted: true },
      }),
    });
    const rc = $("#receipt");
    rc.textContent = `Makbuz → seq ${r.seq} · ${r.ingested_at} · özet ${shortHash(r.record_hash)}`;
    show(rc);
    toast("Log şifrelendi, imzalandı ve sona eklendi.");
    if (can("auditor")) await loadAll();
  } catch (err) {
    toast(err.message, true);
  }
});

$("#btn-seed").addEventListener("click", async () => {
  try {
    const r = await api("/api/demo/seed?count=4", { method: "POST" });
    toast(`${r.added.length} örnek log eklendi.`);
    await loadAll();
  } catch (err) { toast(err.message, true); }
});

$("#btn-seal").addEventListener("click", async () => {
  try {
    const r = await api("/api/blocks/seal", { method: "POST" });
    toast(`Blok #${r.block_index} (${r.record_count} kayıt) Ed25519 ile mühürlendi.`);
    show($("#tamper-feedback"), false);
    await loadAll();
  } catch (err) { toast(err.message, true); }
});

$("#btn-verify").addEventListener("click", async () => {
  try {
    await loadAll();
    const v = state.verification;
    toast(v.valid ? "Diskteki defter doğrulandı: sağlam." : `${v.issues.length} ihlal bulundu!`, !v.valid);
  } catch (err) { toast(err.message, true); }
});

async function restore() {
  try {
    await api("/api/demo/restore", { method: "POST" });
    show($("#tamper-feedback"), false);
    toast("Doğrulanmış temiz yedek geri yüklendi.");
    await loadAll();
  } catch (err) { toast(err.message, true); }
}
$("#btn-restore").addEventListener("click", restore);
$("#btn-restore-inline").addEventListener("click", restore);

$("#btn-reset").addEventListener("click", async () => {
  if (!confirm("Demo defteri silinip yeni genesis oluşturulsun mu?")) return;
  try {
    await api("/api/demo/reset", { method: "POST" });
    show($("#tamper-feedback"), false);
    toast("Demo defteri sıfırlandı.");
    await loadAll();
  } catch (err) { toast(err.message, true); }
});

document.querySelectorAll("[data-tamper]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    const action = btn.dataset.tamper;
    const blockIndex = Number($("#tamper-block").value);
    const needsBlock = !["delete_pending", "truncate_tail"].includes(action);
    if (needsBlock && !blockIndex) return toast("Önce en az bir blok mühürleyin.", true);
    try {
      const r = await api("/api/demo/tamper", {
        method: "POST",
        body: JSON.stringify({ action, block_index: blockIndex || 1, record_pos: Number($("#tamper-pos").value || 0) }),
      });
      const fb = $("#tamper-feedback");
      fb.textContent = `Uygulandı: ${r.summary}`;
      show(fb);
      toast(r.verification.valid ? "Saldırı tespit EDİLEMEDİ!" : "Kurcalama tespit edildi.", true);
      await loadAll();
    } catch (err) { toast(err.message, true); }
  })
);

$("#key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = $("#inp-key-file").files[0];
  const pass = $("#inp-key-pass").value;
  $("#inp-key-pass").value = "";
  try {
    const parsed = JSON.parse(await file.text());
    state.auditorKey = await unlockAuditorKey(parsed, pass);
    $("#inp-key-file").value = "";
    $("#key-state").textContent = `AÇIK · ${state.auditorKey.kid}`;
    $("#key-state").className = "badge badge-green";
    show($("#btn-lock"));
    if (state.info && state.auditorKey.kid !== state.info.auditor_kid) {
      toast("Uyarı: bu anahtar sunucunun şifrelediği denetçi anahtarı değil!", true);
    } else {
      toast("Denetçi anahtarı bu sekmede açıldı (sunucuya gönderilmedi).");
    }
    renderChain();
  } catch (err) {
    toast(err.message, true);
  }
});

$("#btn-lock").addEventListener("click", () => {
  state.auditorKey = null;
  state.decrypted = {};
  $("#key-state").textContent = "KİLİTLİ";
  $("#key-state").className = "badge badge-red";
  show($("#btn-lock"), false);
  renderChain();
});

$("#btn-cp-download").addEventListener("click", () => {
  if (!state.checkpoint) return toast("Checkpoint yok.", true);
  const blob = new Blob([JSON.stringify(state.checkpoint, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `chainlog-checkpoint-h${state.checkpoint.height}-s${state.checkpoint.next_seq}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

document.querySelector(".app-shell").addEventListener("click", async (e) => {
  const decBtn = e.target.closest("[data-decrypt]");
  if (decBtn && state.auditorKey) {
    const target = decBtn.dataset.decrypt;
    const recs = target === "pending" ? state.pending : (state.blocks.find((b) => String(b.header.index) === target)?.records || []);
    let ok = 0;
    for (const rec of recs) {
      try {
        state.decrypted[rec.seq] = { ok: true, log: await decryptRecord(rec) };
        ok++;
      } catch (err) {
        state.decrypted[rec.seq] = { ok: false, error: err.message };
      }
    }
    renderChain();
    toast(`${ok}/${recs.length} kayıt çözüldü.`, ok !== recs.length);
    return;
  }

  const proofBtn = e.target.closest("[data-proof-block]");
  if (proofBtn) {
    try {
      const p = await api(`/api/blocks/${proofBtn.dataset.proofBlock}/proof/${proofBtn.dataset.proofSeq}`);
      const local = await verifyInclusion(p.record_hash, p.leaf_index, p.tree_size, p.proof, p.merkle_root);
      $("#proof-body").innerHTML = `
        <p class="help-text">Kayıt seq ${p.seq}, ${p.tree_size} yapraklı ağacın ${p.leaf_index}. yaprağı. Kanıt bu tarayıcıda bağımsız olarak yeniden hesaplandı.</p>
        <div class="pubkey-box"><span class="mono-label">Tarayıcıda doğrulama:</span>
          <span class="badge ${local ? "badge-green" : "badge-red"}">${local ? "✓ KANIT GEÇERLİ" : "✕ KANIT GEÇERSİZ"}</span></div>
        <div class="pubkey-box"><span class="mono-label">Kayıt özeti:</span><code class="mono-code">${escapeHtml(p.record_hash)}</code></div>
        <div class="pubkey-box"><span class="mono-label">Merkle kökü:</span><code class="mono-code">${escapeHtml(p.merkle_root)}</code></div>
        <div class="proof-steps"><span class="mono-label">Denetim yolu (${p.proof.length} adım):</span>
          ${p.proof.length ? p.proof.map((h, i) => `<div class="proof-step">${i + 1}. ${escapeHtml(h)}</div>`).join("") : '<p class="empty-hint">Tek kayıtlı blok: yaprak doğrudan köktür.</p>'}
        </div>`;
      show($("#proof-modal"));
    } catch (err) { toast(err.message, true); }
  }
});

$("#btn-close-modal").addEventListener("click", () => show($("#proof-modal"), false));
$(".modal-backdrop").addEventListener("click", () => show($("#proof-modal"), false));

start().catch((err) => toast(err.message, true));
