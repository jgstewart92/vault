// Where the vault is: the vault program on this computer, reached through native messaging (requests carry an id,
// replies come back by it); or, where no program can run (Firefox for Android), the core inside this extension
// (wasi.js), its file in the extension's own storage.
"use strict";
const builtIn = browser.runtime.getPlatformInfo().then(p => p.os === "android");
let port = null, nextId = 1, waiting = new Map(), lastError = "";
let pendingSave = null;        // a login just submitted on a page, offered in the popup
let clearTimer = null;

function connect() {
  port = browser.runtime.connectNative("org.jste.vault");
  port.onMessage.addListener(m => {
    const w = waiting.get(m.rid);
    if (w) { waiting.delete(m.rid); w(m); }
  });
  port.onDisconnect.addListener(p => {
    lastError = (p.error && p.error.message) || "the vault program stopped";
    for (const w of waiting.values()) w({ ok: false, error: "disconnected: " + lastError });
    waiting.clear();
    port = null;
  });
}

async function ask(message) {
  return (await builtIn) ? VaultCore.ask(message) : askProgram(message);
}

function askProgram(message) {
  if (!port) connect();
  return new Promise(resolve => {
    const rid = nextId++;
    waiting.set(rid, resolve);
    try { port.postMessage(Object.assign({ rid }, message)); }
    catch (e) { waiting.delete(rid); resolve({ ok: false, error: "no vault program: " + e.message }); }
  });
}

// Fills the top frame only, and only when it is still on the origin the login was chosen for.
async function fill(tabId, origin, username, password) {
  const code = `(${pageFill.toString()})(${JSON.stringify(origin)}, ${JSON.stringify(username)}, ${JSON.stringify(password)})`;
  const result = await browser.tabs.executeScript(tabId, { code, frameId: 0 });
  return result && result[0];
}

// Runs in the page: the visible password field (open shadow roots too), the username field by its autocomplete hint,
// else before the password, else after it; values set as typing would, so script-driven pages see them.
function pageFill(origin, username, password) {
  if (location.origin !== origin) return "the page moved to another site";
  const all = [];
  const walk = node => { for (const e of node.querySelectorAll("*")) { if (e.tagName === "INPUT") all.push(e); if (e.shadowRoot) walk(e.shadowRoot); } };
  walk(document);
  const visible = e => e.offsetParent !== null && !e.disabled && !e.readOnly && getComputedStyle(e).visibility !== "hidden";
  const fields = all.filter(visible);
  const kind = e => (e.type || "text").toLowerCase();
  const passwords = fields.filter(e => kind(e) === "password");
  const pass = passwords.find(e => (e.autocomplete || "").includes("current-password")) || passwords[0] || null;
  const text = e => ["text", "email", "tel", ""].includes(kind(e));
  let user = fields.find(e => text(e) && /username|email/.test(e.autocomplete || "")) || null;
  if (!user && pass) {
    const scope = pass.form ? fields.filter(e => e.form === pass.form) : fields;
    const i = scope.indexOf(pass);
    for (let k = i - 1; k >= 0 && !user; k--) if (text(scope[k])) user = scope[k];
    for (let k = i + 1; k < scope.length && !user; k++) if (text(scope[k])) user = scope[k];
  }
  if (!user && !pass) user = fields.find(text) || null;   // a username-first page
  const set = (input, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    input.focus();
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  };
  if (user && username) set(user, username);
  if (pass && password) set(pass, password);
  return pass ? "filled" : user ? "filled the username (the password comes on the next page)" : "no login form here";
}

let copied = null;
async function copy(text) {
  await navigator.clipboard.writeText(text);
  copied = text;
  if (clearTimer) clearTimeout(clearTimer);
  clearTimer = setTimeout(clearCopy, 30000);
}
// what copy put there, gone when it is still there (something copied since stays)
async function clearCopy() {
  if (clearTimer) clearTimeout(clearTimer);
  clearTimer = null;
  try { if ((await navigator.clipboard.readText()) === copied) await navigator.clipboard.writeText(""); } catch (e) {}
  copied = null;
}

// The self-test's clipboard check (P1): a sample copied and cleared as a password is after 30 s; what was on the
// clipboard put back.
async function clipboardTest() {
  const t0 = performance.now(), expected = "copied; cleared; what was there put back";
  let before = null, actual = expected, pass = true;
  try { before = await navigator.clipboard.readText(); } catch (e) {}
  const sample = "vault self-test " + crypto.randomUUID();
  try {
    await copy(sample);
    if ((await navigator.clipboard.readText()) !== sample) { actual = "the copy did not reach the clipboard"; pass = false; }
    else {
      await clearCopy();
      if ((await navigator.clipboard.readText()) === sample) { actual = "the clear left the copy there"; pass = false; }
    }
  } catch (e) {
    actual = "the clipboard refused: " + e.message; pass = false;
  } finally {
    if (before !== null) { try { await navigator.clipboard.writeText(before); } catch (e) {} }
  }
  return { id: "P1", what: "the clipboard (Firefox): a copy, then vault's clear", expected, actual, pass, ms: Math.round(performance.now() - t0) };
}

// The page a fill is for: the active tab when it is a web page, else the last web page that was active (the popup can
// also be opened in a tab of its own).
let lastWebTab = null;
const isWeb = t => t && /^https?:/.test(t.url || "");
browser.tabs.onActivated.addListener(async info => { const t = await browser.tabs.get(info.tabId); if (isWeb(t)) lastWebTab = t; });
browser.tabs.onUpdated.addListener((id, change, t) => { if (t.active && isWeb(t)) lastWebTab = t; });
async function activeTab() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (isWeb(tab)) return tab;
  if (lastWebTab) { try { return await browser.tabs.get(lastWebTab.id); } catch (e) { lastWebTab = null; } }
  return tab;
}

// The toolbar button's badge, where Firefox shows one; nothing is lost where it does not
function badge(details) {
  try { const r = browser.browserAction.setBadgeText(details); if (r && r.catch) r.catch(() => {}); } catch (e) {}
}

let lastFill = null;
async function fillBest(tab) {
  const r = await ask({ cmd: "match", url: tab.url });
  if (!r.ok || !r.items.length) return r.ok ? "no login for this site" : r.error;
  const again = lastFill && lastFill.tab === tab.id && lastFill.url === tab.url && Date.now() - lastFill.time < 30000;
  const index = again ? (lastFill.index + 1) % r.items.length : 0;
  lastFill = { tab: tab.id, url: tab.url, index, time: Date.now() };
  const item = r.items[index];
  if (item.reprompt) return "this login asks for the master password: use the toolbar button";
  const f = await ask({ cmd: "fill", id: item.id });
  if (!f.ok) return f.error;
  return fill(tab.id, new URL(tab.url).origin, f.username, f.password);
}

// Firefox for Android has no keyboard shortcuts: no commands API there
if (browser.commands) browser.commands.onCommand.addListener(async name => {
  if (name !== "fill-login") return;
  const tab = await activeTab();
  const result = await fillBest(tab);
  badge({ text: result === "filled" ? "" : "!", tabId: tab.id });
});

// Who may ask: the extension's own pages (the popup, also when opened in a tab of its own). A content script (watch.js,
// on every page) may only report a sign-in, so a page's process taken over reaches no login.
const ownPage = sender => sender.id === browser.runtime.id && (!sender.tab || (sender.url || "").startsWith(browser.runtime.getURL("")));
// What the popup asks the core itself; fill, copy and the vault file go through their own messages below.
const ASKS = new Set(["status", "unlock", "passwd", "lock", "copies", "copied", "match", "search", "audit", "create", "suggest", "makecode", "keepcode"]);
const originOf = url => { try { return new URL(url).origin; } catch (e) { return ""; } };

browser.runtime.onMessage.addListener(async (m, sender) => {
  if (m.type === "submitted") {   // from watch.js: offer to save what was typed into a login form
    if (!sender.tab || !m.password) return;
    const r = await ask({ cmd: "known", url: sender.tab.url, username: m.username, password: m.password });
    if (r.ok && r.known) return;   // already saved as it is
    pendingSave = { url: sender.tab.url, username: m.username, password: m.password, time: Date.now() };
    badge({ text: "+" });
    return;
  }
  if (!ownPage(sender)) return { ok: false, error: "refused: a content script may only report a sign-in" };
  if (pendingSave && Date.now() - pendingSave.time > 5 * 60000) { pendingSave = null; badge({ text: "" }); }
  if (m.type === "pending") return pendingSave ? { url: pendingSave.url, username: pendingSave.username } : null;
  if (m.type === "save-pending") {
    if (!pendingSave) return { ok: false, error: "nothing to save" };
    const r = await ask({ cmd: "save", url: pendingSave.url, username: pendingSave.username, password: pendingSave.password, master: m.master });
    if (r.ok || !/reprompt/.test(r.error || "")) { pendingSave = null; badge({ text: "" }); }
    return r;
  }
  if (m.type === "drop-pending") { pendingSave = null; badge({ text: "" }); return { ok: true }; }
  if (m.type === "fill") {   // only into the site the popup listed it for: a tab moved since gets nothing
    const tab = m.tabId ? await browser.tabs.get(m.tabId) : await activeTab();
    if (!m.origin || originOf(tab.url) !== m.origin) return { ok: true, result: "the page moved to another site" };
    const f = await ask({ cmd: "fill", id: m.id, master: m.master });
    if (!f.ok) return f;
    return { ok: true, result: await fill(tab.id, m.origin, f.username, f.password) };
  }
  if (m.type === "copy") {
    const f = await ask({ cmd: m.field === "code" ? "totp" : "fill", id: m.id, master: m.master });
    if (!f.ok) return f;
    const text = m.field === "username" ? f.username : m.field === "code" ? f.code : f.password;
    if (!text) return { ok: false, error: "empty" };
    await copy(text);
    return m.field === "code" ? { ok: true, seconds: f.seconds || 0, period: f.period || 30 } : { ok: true };
  }
  if (m.type === "generate") {
    const r = await ask({ cmd: "generate", length: 20 });
    if (r.ok) await copy(r.password);
    return r;
  }
  if (m.type === "ask") {
    if (!m.message || !ASKS.has(m.message.cmd)) return { ok: false, error: "refused: not a request the popup makes" };
    if (m.message.cmd === "lock") await clearCopy();
    return ask(m.message);
  }
  if (m.type === "selftest") {   // the clipboard here, then the core's tests (the program's, or the one inside Firefox)
    const p1 = await clipboardTest(), p = await browser.runtime.getPlatformInfo(), b = await browser.runtime.getBrowserInfo();
    const platform = `${b.name} ${b.version} on ${p.os} ${p.arch}, extension ${browser.runtime.getManifest().version}, ` +
                     ((await builtIn) ? "the core inside Firefox (WebAssembly)" : "the vault program");
    return ask({ cmd: "selftest", platform, extra: [p1] });
  }
  if (m.type === "where") return { builtIn: await builtIn };
  if (await builtIn) {   // the vault file itself, where the extension holds it
    if (m.type === "bring-in") {   // the first vault here: a file from the vault program or the Android app
      const s = await VaultCore.ask({ cmd: "status" });
      if (s.exists) return { ok: false, error: "There is a vault here already: bring the file in to merge it." };
      const b = new Uint8Array(m.data);
      if (b.length < 8 || new TextDecoder().decode(b.subarray(0, 6)) !== "vaultv") return { ok: false, error: "That is not a vault file." };   // any format: the core says which it reads
      await VaultCore.putFile(VaultCore.PATH, b);
      return { ok: true };
    }
    if (m.type === "copy-out") { const d = await VaultCore.vaultFile(); return d ? { ok: true, data: d } : { ok: false, error: "no vault" }; }
    if (m.type === "merge-in") {
      const other = "/vault/other.vault";
      await VaultCore.putFile(other, new Uint8Array(m.data));
      const r = await VaultCore.ask({ cmd: "merge", path: other, password: m.password });
      await VaultCore.dropFile(other);
      return r;
    }
    if (m.type === "import") return VaultCore.importBytes(m.data, m.password);
    if (m.type === "check-in") {   // read in memory with this vault's key: nothing is written to the copy
      const other = "/vault/check.vault";
      await VaultCore.putFile(other, new Uint8Array(m.data));
      const r = await VaultCore.ask({ cmd: "checkcopy", path: other });
      await VaultCore.dropFile(other);
      return r;
    }
  }
  if (m.type === "tab") { const t = await activeTab(); return { url: t.url, id: t.id }; }
});
