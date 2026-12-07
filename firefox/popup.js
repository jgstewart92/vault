"use strict";
const $ = id => document.getElementById(id);
const send = m => browser.runtime.sendMessage(m);
const ask = message => send({ type: "ask", message });
const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  for (const k of kids) e.append(k);
  return e;
};
function show(...nodes) { const s = $("state"); s.replaceChildren(...nodes); }
let builtIn = false;   // the vault inside Firefox (Firefox for Android), not the vault program
function message(text, cls) { const n = $("message"); if (n) { n.textContent = text; n.className = cls || ""; } }

async function start() {
  if ((await browser.runtime.getPlatformInfo()).os === "android") document.documentElement.classList.add("android");
  builtIn = (await send({ type: "where" })).builtIn;
  const s = await ask({ cmd: "status" });
  if (!s.ok) {
    show(el("h1", {}, "Vault is not connected"),
         el("p", {}, "Run ", el("code", {}, "vault firefox"), " once in the vault folder (it tells Firefox where the program is), then open this again."),
         el("p", { class: "error" }, s.error || ""));
    return;
  }
  if (!s.exists && builtIn) return firstVault();
  if (!s.exists) {
    show(el("h1", {}, "No vault yet"), el("p", {}, "Make one in a terminal: ", el("code", {}, "vault init")),
         el("p", {}, "Expected at ", el("code", {}, s.vault)));
    return;
  }
  if (!s.unlocked) return locked(s);
  return unlocked();
}

// The self-test: the clipboard, then the core's tests on this device; Copy report puts the report on the clipboard
// (nothing of the vault is in it). back: the view to return to.
async function selftest(back) {
  const state = el("p", { id: "selftest-state" }, "Running: a few seconds. It copies a sample; what was on the clipboard is put back.");
  const report = el("pre", { class: "report" }), copyReport = el("button", { disabled: "" }, "Copy report");
  show(el("h1", {}, "Self-test"), state, report,
       el("div", { class: "bar" }, copyReport, el("button", { onclick: back }, "Close")), el("p", { id: "message" }));
  const r = await send({ type: "selftest" }), t = r && r.selftest;
  if (!r || !r.ok || !t) { state.textContent = "The self-test could not run: " + ((r && r.error) || "no reply"); state.className = "error"; return; }
  state.textContent = `Self-test: ${t.passed} passed, ${t.failed} failed`;
  state.className = t.failed ? "error" : "ok";
  report.textContent = t.report;
  copyReport.removeAttribute("disabled");
  copyReport.onclick = async () => {
    try { await navigator.clipboard.writeText(t.report); message("The report is copied: nothing of the vault is in it.", "ok"); }
    catch (e) { message("Could not copy: " + e.message, "error"); }
  };
}
// this device's offset from UTC, for the end of a wait after wrong tries: the core inside Firefox knows only UTC
const zone = () => -new Date().getTimezoneOffset() * 60;
const selftestButton = () => el("button", { onclick: () => selftest(start) }, "Self-test");

function locked(s) {
  const pw = el("input", { type: "password", placeholder: "Master password", autofocus: "" });
  const go = async () => {
    message("Opening…");
    const r = await ask({ cmd: "unlock", password: pw.value, zone: zone() });
    pw.value = "";
    if (!r.ok) { message(r.error, "error"); pw.focus(); return; }
    unlocked(r.note);
  };
  pw.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  show(el("h1", {}, "Vault is locked"), pw, el("div", { class: "bar" }, el("button", { onclick: go }, "Unlock"), selftestButton()),
       el("p", { id: "message" }), el("p", {}, builtIn ? "Kept in Firefox on this device" : s.vault),
       ...(builtIn ? [el("div", { class: "bar" }, el("button", { onclick: byCode }, "Forgot it? Open with the recovery code"))] : []));
  pw.focus();
}

// The master password forgotten: the recovery code opens the vault inside Firefox, then a new master password is set.
function byCode() {
  const code = el("input", { type: "password", placeholder: "Recovery code (fourteen groups of four)", id: "code" });
  const go = async () => {
    message("Opening (a few seconds)…");
    const r = await ask({ cmd: "unlock", code: code.value, zone: zone() });
    code.value = "";
    if (!r.ok) { message(r.error, "error"); code.focus(); return; }
    newPassword();
  };
  code.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  show(el("h1", {}, "Open with the recovery code"), el("p", {}, "The code from the paper you kept. Then you choose a new master password."),
       code, el("div", { class: "bar" }, el("button", { onclick: go }, "Open"), el("button", { onclick: start }, "Back")), el("p", { id: "message" }));
  code.focus();
}

function newPassword() {
  const a = el("input", { type: "password", placeholder: "New master password" }), b = el("input", { type: "password", placeholder: "Again" });
  const set = async () => {
    if (!a.value) { message("Type a master password.", "error"); return; }
    if (a.value !== b.value) { message("The two do not match.", "error"); return; }
    message("Setting it (a few seconds)…");
    const r = await ask({ cmd: "passwd", password: a.value });
    a.value = b.value = "";
    if (!r.ok) { message(r.error, "error"); return; }
    await unlocked();
    message("The new master password opens the vault, and so does the recovery code." + (r.note ? " " + r.note : ""), "ok");
  };
  show(el("h1", {}, "Opened with the recovery code: a new master password"), a, b,
       el("div", { class: "bar" }, el("button", { onclick: set }, "Set the new master password")), el("p", { id: "message" }));
  a.focus();
}

let pageTab = null;   // the page this popup is over
let totpTimer = null;
let auditMap = new Map();

function stopTotpMeter() {
  if (totpTimer) clearInterval(totpTimer);
  totpTimer = null;
  const meter = $("totp-meter");
  if (meter) meter.replaceChildren();
}

function showTotpMeter(seconds, period) {
  stopTotpMeter();
  const meter = $("totp-meter");
  if (!meter || !seconds || seconds <= 0) return;
  const total = Math.max(1, period || 30);
  let left = seconds;
  const label = el("div", { class: "totp-label" });
  const fill = el("div", { class: "totp-fill" });
  meter.replaceChildren(el("div", { class: "totp-meter" }, label, el("div", { class: "totp-track" }, fill)));
  const draw = () => {
    if (left <= 0) { stopTotpMeter(); return; }
    label.textContent = `Code valid for ${left} s`;
    fill.style.width = `${Math.max(0, Math.min(100, Math.round((left / total) * 100)))}%`;
    fill.className = left <= 5 ? "totp-fill low" : "totp-fill";
    left--;
  };
  draw();
  totpTimer = setInterval(draw, 1000);
}

function findingTagText(f) {
  const t = [];
  if (f.leaked) t.push("■ LEAKED");
  if (f.reused) t.push(`▲ REUSED (${f.reuseCount || 2}×)`);
  if (f.short) t.push("▲ SHORT");
  if (f.run) t.push("▲ RUN");
  return t.join("  ");
}

// An item that asks for the master password again: asked here, once per popup.
const verified = new Map();
function askAgain(item) {
  return new Promise(resolve => {
    const pw = el("input", { type: "password", placeholder: "Master password for " + item.name });
    const box = el("div", { class: "save" }, el("div", {}, "This login asks for the master password"), pw);
    pw.addEventListener("keydown", e => { if (e.key === "Enter") { box.remove(); resolve(pw.value); } if (e.key === "Escape") { box.remove(); resolve(null); } });
    $("state").prepend(box);
    pw.focus();
  });
}

function itemRow(item) {
  const act = async (type, field) => {
    let master = verified.get(item.id);
    if (item.reprompt && master === undefined && !(type === "copy" && field === "username")) {
      master = await askAgain(item);
      if (master === null) return;
    }
    // the origin this list was made for: the fill refuses a tab that has moved to another site since
    const origin = (() => { try { return new URL(pageTab.url).origin; } catch (e) { return ""; } })();
    const r = await send({ type, id: item.id, field, tabId: pageTab && pageTab.id, origin, master });
    if (item.reprompt && r.ok && master) verified.set(item.id, master);
    if (!r.ok && /reprompt/.test(r.error || "")) { verified.delete(item.id); message("Wrong master password", "error"); return; }
    if (type === "fill" && r.ok) { if (r.result === "filled") window.close(); else message(r.result, "error"); return; }
    if (r.ok && field === "code" && r.seconds) showTotpMeter(r.seconds, r.period);
    message(r.ok ? (field === "code" ? "Code copied" : field === "username" ? "User copied" : "Password copied") + " (cleared in 30 s)" : r.error,
            r.ok ? "ok" : "error");
  };
  const buttons = [el("button", { onclick: () => act("fill") }, "Fill"),
                   el("button", { onclick: () => act("copy", "username") }, "User"),
                   el("button", { onclick: () => act("copy", "password") }, "Pass")];
  if (item.totp) buttons.push(el("button", { onclick: () => act("copy", "code") }, "Code"));
  const whoKids = [el("div", { class: "name" }, item.name), el("div", { class: "user" }, item.username || "")];
  const f = auditMap.get(item.id);
  if (f) whoKids.push(el("div", { class: "health-tag " + (f.leaked ? "error" : "warn") }, findingTagText(f)));
  return el("div", { class: "row" }, el("div", { class: "who" }, ...whoKids), ...buttons);
}

async function unlocked(note) {
  stopTotpMeter();
  auditMap = new Map();
  const tab = pageTab = await send({ type: "tab" });
  const matches = el("div"), results = el("div");
  const search = el("input", { type: "search", placeholder: "Search the vault" });
  const healthPanel = el("div", { id: "health-panel", class: "health-panel" });
  healthPanel.hidden = true;
  const healthBtn = el("button", { id: "health-btn" }, "Health");
  const statusBar = el("div", { id: "status-bar", class: "status-bar" });
  const parts = [statusBar];
  const pending = await send({ type: "pending" });
  if (pending) {
    let host = pending.url;
    try { host = new URL(pending.url).host; } catch (e) {}
    parts.push(el("div", { class: "save" }, el("div", {}, `Save the login for ${host} (${pending.username || "no user"})?`),
      el("div", { class: "bar" },
        el("button", { onclick: async () => {
          let r = await send({ type: "save-pending" });
          if (!r.ok && r.error === "reprompt") {   // an update to a login that asks for the master password first
            const master = await askAgain({ name: r.name || host });
            if (master === null) return;
            r = await send({ type: "save-pending", master });
          }
          await unlocked();
          message(r.ok ? (r.added ? "Saved " + r.added : "Updated " + r.updated) : /reprompt/.test(r.error || "") ? "Wrong master password" : r.error,
                  r.ok ? "ok" : "error");
        } }, "Save"),
        el("button", { onclick: async () => { await send({ type: "drop-pending" }); unlocked(); } }, "Not now"))));
  }
  parts.push(el("div", { class: "label" }, "This site"), matches, search, results,
             el("div", { class: "bar" },
               el("button", { onclick: async () => { const r = await send({ type: "generate" }); message(r.ok ? "A new password is copied (cleared in 30 s)" : r.error, r.ok ? "ok" : "error"); } }, "New password"),
               healthBtn,
               el("button", { onclick: async () => { stopTotpMeter(); await ask({ cmd: "lock" }); start(); } }, "Lock"), selftestButton()),
             healthPanel,
             el("div", { id: "totp-meter" }),
             el("p", { id: "message" }));
  if (builtIn) {
    const c = await ask({ cmd: "copies" });   // the record beside the vault: when the last copy was made
    const check = el("input", { type: "file", accept: ".vault", id: "check-file" });
    check.addEventListener("change", () => { if (check.files[0]) checkIn(check.files[0]); });
    if (c.ok) parts.splice(parts.length - 1, 0, el("p", { id: "copies", class: c.due ? "error" : "" },
      (c.due ? "Copies: " : "") + c.said + (c.due ? ". Save a copy, then move it off this phone." : "")));
    parts.push(el("div", { class: "bar" },
      el("button", { onclick: saveCopy }, "Save a copy"),
      el("button", { onclick: () => pick(".vault", mergeIn) }, "Merge a vault file"),
      el("button", { onclick: () => pick(".json,.csv", importIn) }, "Import")),
      el("div", { class: "bar" }, el("button", { onclick: recoveryCode }, "Recovery code")),
      el("label", { class: "label", for: "check-file" }, "Check a copy you kept (it opens, and what it holds against this vault; nothing is changed):"), check);
  }
  show(...parts);
  if (note) message(note, "error");
  const st = await ask({ cmd: "status" });
  if (st.ok && st.unlocked) {
    const kf = st.hasKeyfile ? " · Keyfile" : "";
    const fmt = st.format || 0;
    const badge = fmt >= 4 && st.hasCode ? `● Format ${fmt} · PQ recovery${kf}`
                : fmt >= 4 ? `○ Format ${fmt} · No recovery code${kf}`
                : fmt > 0 ? `▲ Legacy format ${fmt}${kf}` : `○ Unlocked${kf}`;
    statusBar.replaceChildren(el("span", { class: fmt >= 4 && st.hasCode ? "ok" : fmt > 0 && fmt < 4 ? "warn" : "" }, badge));
  }
  const aud = await ask({ cmd: "audit" });
  if (aud.ok && aud.audit) {
    const a = aud.audit;
    const list = Array.isArray(a.issues) ? a.issues : [];
    for (const f of list) if (f && f.id) auditMap.set(f.id, f);
    if (a.flagged > 0) {
      healthBtn.textContent = `Health (${a.flagged})`;
      healthBtn.className = a.leaked > 0 ? "error" : "warn";
    }
    const rows = [el("div", { class: a.flagged ? (a.leaked ? "error" : "warn") : "ok" },
      a.logins === 0 ? "○ No active logins with passwords."
      : a.flagged === 0 ? `● All ${a.logins} logins look strong.`
      : `${a.leaked ? "■" : "▲"} ${a.flagged} of ${a.logins} logins need attention (${a.leaked} leaked, ${a.reused} reused, ${a.weak} weak)`)];
    for (const f of list) {
      const peers = Array.isArray(f.reusedWith) && f.reusedWith.length ? ` · with ${f.reusedWith.join(", ")}` : "";
      rows.push(el("div", { class: "health-row" },
        el("div", {}, f.name || "(unnamed)", f.username ? ` (${f.username})` : ""),
        el("div", { class: f.leaked ? "error" : "warn" }, findingTagText(f) + peers)));
    }
    healthPanel.replaceChildren(...rows);
  }
  healthBtn.onclick = () => { healthPanel.hidden = !healthPanel.hidden; };
  const m = await ask({ cmd: "match", url: tab.url });
  if (!m.ok) { message(m.error, "error"); if (m.error === "locked") start(); return; }
  matches.replaceChildren(...(m.items.length ? m.items.map(itemRow) : [el("p", {}, "No login for this site")]));
  let timer = null;
  search.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      if (!search.value.trim()) { results.replaceChildren(); return; }
      const r = await ask({ cmd: "search", query: search.value });
      results.replaceChildren(...(r.ok ? r.items.slice(0, 30).map(itemRow) : [el("p", { class: "error" }, r.error)]));
    }, 120);
  });
  search.focus();
}

// ---- the vault file, where Firefox holds it (Firefox for Android) ----

// The first setup's "Make one for me": the core makes it ("suggest"); it is shown here only, never on
// the clipboard, and Use this password puts it in the two fields: only "Make a new vault" makes the vault. madeSeconds
// after it was made it is dropped, with the fields that hold it, and the popup shows only Resume, which makes a new one.
var madeSeconds = 300;   // a property of the window, so a test can shorten it
let madeTimer = null;

function firstVault(makeOne) {
  clearInterval(madeTimer);
  madeTimer = null;
  const a = el("input", { type: "password", placeholder: "Master password" }), b = el("input", { type: "password", placeholder: "Again" });
  let made = "", madeAt = 0, chars = false;
  const shown = el("p", { id: "made", class: "made" }), said = el("p", { id: "made-said" });
  const box = el("div", {}, shown, said,
                 el("p", { class: "warn" }, "Write it down or keep it in another password manager now: it is the only way in besides the recovery code."),
                 el("div", { class: "bar" }, el("button", { onclick: () => { if (made) a.value = b.value = made; } }, "Use this password")));
  box.hidden = true;
  const another = el("button", { onclick: () => fresh() }, "Make one for me");
  const kind = el("button", { onclick: () => { chars = !chars; fresh(); } }, "20 characters instead");
  const forget = gone => {
    if (made) { if (a.value.includes(made)) a.value = ""; if (b.value.includes(made)) b.value = ""; }
    made = "";
    shown.textContent = said.textContent = "";
    box.hidden = true;
    clearInterval(madeTimer);
    madeTimer = null;
    if (gone) show(el("div", { class: "bar" }, el("button", { onclick: () => firstVault(true) }, "Resume")));
  };
  const fresh = async () => {
    forget(false);
    const r = await ask({ cmd: "suggest", characters: chars });
    if (!r.ok) { message(r.error, "error"); return; }
    made = r.password;
    madeAt = Date.now();
    shown.textContent = made;
    said.textContent = r.said;
    box.hidden = false;
    another.textContent = "Another";
    kind.textContent = chars ? "8 words instead" : "20 characters instead";
    madeTimer = setInterval(() => { if (Date.now() - madeAt >= madeSeconds * 1000) forget(true); }, 250);
  };
  const make = async () => {
    if (!a.value) { message("Type a master password.", "error"); return; }
    if (a.value !== b.value) { message("The two do not match.", "error"); return; }
    const password = a.value;   // read before forget, which empties a field holding the made one
    forget(false);
    message("Making the vault (a few seconds)…");
    const r = await ask({ cmd: "create", password });
    a.value = b.value = "";
    if (!r.ok) { message(r.error, "error"); return; }
    setupCopy();
  };
  const file = el("input", { type: "file", accept: ".vault", id: "vault-file" });
  file.addEventListener("change", async () => {
    if (!file.files[0]) return;
    const r = await send({ type: "bring-in", data: await file.files[0].arrayBuffer() });
    if (!r.ok) { message(r.error, "error"); return; }
    start();
  });
  show(el("h1", {}, "No vault in Firefox yet"),
       el("p", {}, "Make one: its master password is the way in, at least 12 characters. Once it is made, a recovery code (on paper) can be a second way in for a forgotten one."), a, b,
       el("div", { class: "bar" }, another, kind), box,
       el("div", { class: "bar" }, el("button", { onclick: make }, "Make a new vault")),
       el("p", {}, "Or open a vault file: passwords.vault from the vault program or the Android app."), file,
       el("p", { id: "message" }));
  if (makeOne) fresh();
}

function pick(accept, then) {
  const f = el("input", { type: "file", accept, id: "pick-file" });
  f.style.display = "none";
  f.addEventListener("change", () => { if (f.files[0]) then(f.files[0]); f.remove(); });
  document.body.append(f);
  f.click();
}

// Setup's last step: a copy offered at once (it lands in this phone's Downloads, to be moved off it); not now is fine.
function setupCopy() {
  show(el("h1", {}, "One more step: a copy away from this phone"),
       el("p", {}, "A copy keeps the vault when this phone or Firefox's data is lost. Firefox saves it to Downloads on this phone: " +
                   "move it from there to a computer, a USB stick or a cloud folder. It opens with the same master password."),
       el("div", { class: "bar" },
         el("button", { onclick: async () => { await saveCopy(true); } }, "Save a copy now"),
         el("button", { onclick: async () => { await unlocked(); message("Not now: Save a copy, below the list, makes one later.", "ok"); } }, "Not now")),
       el("p", { id: "message" }));
}

// The copy as a download, recorded beside the vault (on this device's own disk: Downloads), so the line says when.
async function saveCopy(fromSetup) {
  const r = await send({ type: "copy-out" });
  if (!r.ok) { message(r.error, "error"); return; }
  const url = URL.createObjectURL(new Blob([r.data], { type: "application/octet-stream" }));
  const a = el("a", { href: url, download: "passwords.vault" });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  const rec = await ask({ cmd: "copied", how: "same disk", place: "Firefox's downloads on this device" });
  if (fromSetup === true || rec.ok) await unlocked();
  message("Firefox now offers the copy as a download: passwords.vault, to Downloads. Move it off this phone." +
          (rec.ok ? "" : " (Not recorded: " + rec.error + ")"), rec.ok ? "ok" : "error");
}

// A copy kept somewhere, read with this vault's key: whether it opens, and what it holds against the vault here.
async function checkIn(file) {
  message("Checking (a few seconds)…");
  const r = await send({ type: "check-in", data: await file.arrayBuffer() });
  if (!r.ok) { message(r.error, "error"); return; }
  const merge = el("button", { onclick: async () => {
    const m = await send({ type: "merge-in", data: await file.arrayBuffer() });
    await unlocked();
    message(m.ok ? `Merged: ${m.added} new, ${m.updated} newer.` : m.error, m.ok ? "ok" : "error");
  } }, "Merge it into this vault");
  show(el("h1", { id: "check-title", class: r.opens ? "ok" : "error" },
          r.opens ? "The copy opens: what it holds, against this vault" : "The copy does not open with this vault's key"),
       el("pre", { class: "report" }, r.report || ""),
       el("div", { class: "bar" }, ...(r.opens ? [merge] : []), el("button", { onclick: () => unlocked() }, "Close")), el("p", { id: "message" }));
}

// Print a page: Firefox's print, or on a phone Android's print service. A device with none prints nothing and Firefox
// does not say so (an extension cannot ask Android whether a print service exists): said here, the code stays shown.
const CANT_PRINT = "This device can't print. Write the code down.";
function printPage() {
  if (typeof window.print !== "function") { message(CANT_PRINT, "error"); return; }
  try { window.print(); } catch (e) { message(CANT_PRINT, "error"); return; }
  if (document.documentElement.classList.contains("android")) message("No print screen opened? " + CANT_PRINT);
}

// A recovery code: the master password first; shown once, with a page to print; in force only once kept.
async function recoveryCode() {
  const s = await ask({ cmd: "status" });
  const master = await askAgain({ name: "a recovery code" });
  if (master === null) return;
  message("Making the code (a few seconds)…");
  const r = await ask({ cmd: "makecode", master });
  if (!r.ok) { message(/wrong master/.test(r.error || "") ? "Wrong master password: no code made" : r.error, "error"); return; }
  const had = s.hasCode;
  const sheet = el("pre", { class: "sheet" }, r.sheet || "");
  const drop = async () => { sheet.textContent = ""; await unlocked(); message(had ? "No new code: the one made before still opens the vault." : "No code was made.", "ok"); };
  show(el("h1", {}, "Recovery code: shown this once"),
       el("p", { class: "code", id: "recovery-code" }, r.code),
       el("p", {}, "Write it on paper, or print the page, and keep it away from this phone: whoever has it opens the vault. " +
                   "If the master password is forgotten: Forgot it? on the lock screen, this code, then a new master password."),
       el("p", {}, had ? "The code made before will open only copies saved before now." :
                         "This 256-bit post-quantum (ML-KEM-1024) recovery code keeps working after master password changes (format 4, vault 0.8.0 or later)."),
       el("div", { class: "bar" },
         el("button", { onclick: printPage }, "Print a page"),
         el("button", { onclick: async () => {
           const k = await ask({ cmd: "keepcode" });
           if (!k.ok) { message(k.error, "error"); return; }
           sheet.textContent = "";
           await unlocked();
           message("The new recovery code is in force." + (k.note ? " " + k.note : ""), k.note ? "error" : "ok");
         } }, "Written down or printed: put it in force"),
         el("button", { onclick: drop }, "No new code")),
       el("p", { id: "message" }), sheet);
}

async function mergeIn(file) {
  const password = await askAgain({ name: file.name });
  if (password === null) return;
  message("Merging (a few seconds)…");
  const r = await send({ type: "merge-in", data: await file.arrayBuffer(), password });
  await unlocked();
  message(r.ok ? `Merged: ${r.added} new, ${r.updated} newer.` : r.error, r.ok ? "ok" : "error");
}

// the file password chosen in Bitwarden when the export was made; why: none was given yet, or a wrong one
function askFilePassword(why) {
  return new Promise(resolve => {
    const pw = el("input", { type: "password", placeholder: "File password of the export" });
    const box = el("div", { class: "save" }, el("div", {}, why), pw);
    pw.addEventListener("keydown", e => { if (e.key === "Enter") { box.remove(); resolve(pw.value); } if (e.key === "Escape") { box.remove(); resolve(null); } });
    $("state").prepend(box);
    pw.focus();
  });
}

async function importIn(file) {
  const data = await file.arrayBuffer();
  let r = await send({ type: "import", data }), password = null;
  while (r.ask) {   // a Bitwarden export protected by a file password: asked until it opens or is given up
    password = await askFilePassword(r.report);
    if (password === null) { message("Nothing was imported.", "error"); return; }
    message("Opening the export (a few seconds)…");
    r = await send({ type: "import", data, password });
  }
  await unlocked();
  message(r.report + (!r.ok ? "" : password !== null ? " Delete the export file now: it holds every password behind its file password alone."
                                                      : " Delete the export file now: it is not encrypted."), r.ok ? "ok" : "error");
}

start().catch(e => show(el("h1", {}, "Vault could not start"), el("p", { class: "error" }, String(e && e.message || e))));
