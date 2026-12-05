// vault's core as WebAssembly (core.wasm, built from wasm.c) for Firefox where no vault program can run, as on Firefox
// for Android. Wasi answers the WASI calls the core makes (preview 1) over files held in memory: the vault file, its
// backups, a file brought in. VaultCore keeps those files in the extension's own storage (keys "vfs:" + path, base64)
// and passes requests to the core; the background page owns it.
"use strict";

class WasiExit extends Error {
  constructor(code) { super("exit " + code); this.code = code; }
}

function Wasi() {
  const OK = 0, EBADF = 8, EEXIST = 20, EINVAL = 28, EISDIR = 31, ENOENT = 44, ENOSYS = 52, ENOTDIR = 54;
  const CHAR = 2, DIR = 3, FILE = 4;
  const files = new Map(), dirs = new Set([""]), changed = new Set(), fds = new Map(), inodes = new Map();
  const enc = new TextEncoder(), dec = new TextDecoder();
  let nextFd = 4, memory = null;
  const w = { files, dirs, changed, stdout: "" };
  const view = () => new DataView(memory.buffer);
  const bytes = (p, n) => new Uint8Array(memory.buffer, p, n);
  const parent = p => p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "";
  const inode = p => { if (!inodes.has(p)) inodes.set(p, inodes.size + 1); return BigInt(inodes.get(p)); };
  const now = () => BigInt(Date.now()) * 1000000n;
  const clean = p => p.split("/").filter(s => s && s !== ".").join("/");

  w.mkdirs = p => { for (let d = clean(p); d && !dirs.has(d); d = parent(d)) dirs.add(d); };
  w.put = (path, data) => { const p = clean(path); w.mkdirs(parent(p)); files.set(p, new Uint8Array(data)); changed.add(p); };
  w.get = path => files.get(clean(path)) || null;
  w.drop = path => { const p = clean(path); if (files.delete(p)) changed.add(p); };
  w.use = m => { memory = m; };

  function resolve(fd, p, n) {
    const base = fd === 3 ? "" : fds.has(fd) && fds.get(fd).dir ? fds.get(fd).path : null;
    if (base === null) return null;
    const out = base ? base.split("/") : [];
    for (const part of dec.decode(bytes(p, n)).split("/")) {
      if (!part || part === ".") continue;
      if (part === "..") out.pop(); else out.push(part);
    }
    return out.join("/");
  }

  // filestat: dev, ino, filetype, nlink, size, atim, mtim, ctim
  function stat(ptr, path) {
    const isDir = dirs.has(path), data = files.get(path);
    if (!isDir && !data) return ENOENT;
    const v = view();
    v.setBigUint64(ptr, 0n, true);
    v.setBigUint64(ptr + 8, inode(path), true);
    v.setUint8(ptr + 16, isDir ? DIR : FILE);
    v.setBigUint64(ptr + 24, 1n, true);
    v.setBigUint64(ptr + 32, BigInt(isDir ? 0 : data.length), true);
    for (const o of [40, 48, 56]) v.setBigUint64(ptr + o, now(), true);
    return OK;
  }

  function opened(path, dir, append) {
    fds.set(nextFd, { path, dir, pos: 0, append });
    return nextFd++;
  }

  const calls = {
    args_sizes_get(count, size) { const v = view(); v.setUint32(count, 0, true); v.setUint32(size, 0, true); return OK; },
    args_get() { return OK; },
    environ_sizes_get(count, size) { const v = view(); v.setUint32(count, 0, true); v.setUint32(size, 0, true); return OK; },
    environ_get() { return OK; },
    clock_time_get(id, precision, ptr) {
      view().setBigUint64(ptr, id === 0 ? now() : BigInt(Math.round(performance.now() * 1e6)), true);
      return OK;
    },
    random_get(p, n) {
      for (let i = 0; i < n; i += 65536) crypto.getRandomValues(bytes(p + i, Math.min(65536, n - i)));
      return OK;
    },
    proc_exit(code) { throw new WasiExit(code); },
    fd_prestat_get(fd, ptr) {
      if (fd !== 3) return EBADF;
      const v = view();
      v.setUint8(ptr, 0);
      v.setUint32(ptr + 4, 1, true);
      return OK;
    },
    fd_prestat_dir_name(fd, p, n) {
      if (fd !== 3) return EBADF;
      bytes(p, n).set(enc.encode("/").subarray(0, n));
      return OK;
    },
    fd_fdstat_get(fd, ptr) {
      const f = fds.get(fd);
      const type = fd < 3 ? CHAR : fd === 3 || (f && f.dir) ? DIR : f ? FILE : 0;
      if (!type) return EBADF;
      const v = view();
      v.setUint8(ptr, type);
      v.setUint16(ptr + 2, 0, true);
      v.setBigUint64(ptr + 8, 0xffffffffffffffffn, true);
      v.setBigUint64(ptr + 16, 0xffffffffffffffffn, true);
      return OK;
    },
    fd_filestat_get(fd, ptr) {
      if (fd === 3) return stat(ptr, "");
      const f = fds.get(fd);
      return f ? stat(ptr, f.path) : EBADF;
    },
    path_filestat_get(fd, flags, p, n, ptr) {
      const path = resolve(fd, p, n);
      return path === null ? EBADF : stat(ptr, path);
    },
    path_open(fd, dirflags, p, n, oflags, rights, inherited, fdflags, out) {
      const path = resolve(fd, p, n);
      if (path === null) return EBADF;
      const CREAT = 1, DIRECTORY = 2, EXCL = 4, TRUNC = 8;
      if (dirs.has(path)) {
        if (oflags & (CREAT | TRUNC)) return oflags & EXCL ? EEXIST : EISDIR;
        view().setUint32(out, opened(path, true, false), true);
        return OK;
      }
      if (oflags & DIRECTORY) return files.has(path) ? ENOTDIR : ENOENT;
      if (files.has(path)) {
        if ((oflags & CREAT) && (oflags & EXCL)) return EEXIST;
        if (oflags & TRUNC) { files.set(path, new Uint8Array(0)); changed.add(path); }
      } else {
        if (!(oflags & CREAT)) return ENOENT;
        if (!dirs.has(parent(path))) return ENOENT;
        files.set(path, new Uint8Array(0));
        changed.add(path);
      }
      view().setUint32(out, opened(path, false, !!(fdflags & 1)), true);
      return OK;
    },
    fd_close(fd) {
      if (fds.delete(fd) || fd < 4) return OK;
      return EBADF;
    },
    fd_sync(fd) { return fd < 4 || fds.has(fd) ? OK : EBADF; },
    fd_seek(fd, offset, whence, out) {
      const f = fds.get(fd);
      if (!f || f.dir) return EBADF;
      const size = files.get(f.path).length, off = Number(offset);
      const pos = whence === 0 ? off : whence === 1 ? f.pos + off : size + off;
      if (pos < 0) return EINVAL;
      f.pos = pos;
      view().setBigUint64(out, BigInt(pos), true);
      return OK;
    },
    fd_read(fd, iovs, count, out) {
      const f = fds.get(fd), v = view();
      if (fd === 0) { v.setUint32(out, 0, true); return OK; }
      if (!f || f.dir) return EBADF;
      const data = files.get(f.path);
      let total = 0;
      for (let i = 0; i < count; i++) {
        const p = v.getUint32(iovs + 8 * i, true), n = v.getUint32(iovs + 8 * i + 4, true);
        const k = Math.max(0, Math.min(n, data.length - f.pos));
        bytes(p, k).set(data.subarray(f.pos, f.pos + k));
        f.pos += k;
        total += k;
        if (k < n) break;
      }
      view().setUint32(out, total, true);
      return OK;
    },
    fd_write(fd, iovs, count, out) {
      const v = view(), parts = [];
      for (let i = 0; i < count; i++) parts.push(bytes(v.getUint32(iovs + 8 * i, true), v.getUint32(iovs + 8 * i + 4, true)).slice());
      let total = 0;
      if (fd === 1 || fd === 2) {
        for (const b of parts) { w.stdout += dec.decode(b); total += b.length; }
        view().setUint32(out, total, true);
        return OK;
      }
      const f = fds.get(fd);
      if (!f || f.dir) return EBADF;
      let data = files.get(f.path);
      if (f.append) f.pos = data.length;
      for (const b of parts) {
        const end = f.pos + b.length;
        if (end > data.length) { const grown = new Uint8Array(end); grown.set(data); data = grown; }
        data.set(b, f.pos);
        f.pos = end;
        total += b.length;
      }
      files.set(f.path, data);
      changed.add(f.path);
      view().setUint32(out, total, true);
      return OK;
    },
    fd_readdir(fd, buf, len, cookie, out) {
      const f = fds.get(fd), path = fd === 3 ? "" : f && f.dir ? f.path : null;
      if (path === null) return EBADF;
      const prefix = path ? path + "/" : "", names = [[".", DIR], ["..", DIR]];
      for (const d of dirs) if (d && parent(d) === path) names.push([d.slice(prefix.length), DIR]);
      for (const p of files.keys()) if (parent(p) === path) names.push([p.slice(prefix.length), FILE]);
      const target = bytes(buf, len);
      let used = 0;
      for (let i = Number(cookie); i < names.length && used < len; i++) {
        const name = enc.encode(names[i][0]), e = new Uint8Array(24 + name.length), d = new DataView(e.buffer);
        d.setBigUint64(0, BigInt(i + 1), true);
        d.setBigUint64(8, inode(prefix + names[i][0]), true);
        d.setUint32(16, name.length, true);
        d.setUint8(20, names[i][1]);
        e.set(name, 24);
        const k = Math.min(e.length, len - used);
        target.set(e.subarray(0, k), used);
        used += k;
      }
      view().setUint32(out, used, true);
      return OK;
    },
    fd_fdstat_set_flags() { return OK; },
    fd_filestat_set_size(fd, size) {   // truncate
      const f = fds.get(fd);
      if (!f || f.dir) return EBADF;
      const data = files.get(f.path), n = Number(size), next = new Uint8Array(n);
      next.set(data.subarray(0, Math.min(n, data.length)));
      files.set(f.path, next);
      changed.add(f.path);
      return OK;
    },
    poll_oneoff(subs, events, count, out) {   // sleeping (nanosleep): clock subscriptions only, waited out
      const v = view();
      let written = 0;
      for (let i = 0; i < count; i++) {
        const s = subs + 48 * i;
        if (v.getUint8(s + 8) !== 0) continue;
        const timeout = v.getBigUint64(s + 24, true), absolute = v.getUint16(s + 40, true) & 1;
        const ms = Number(absolute ? timeout - now() : timeout) / 1e6;
        for (const end = performance.now() + ms; performance.now() < end;) {}
        const e = events + 32 * written++;
        v.setBigUint64(e, v.getBigUint64(s, true), true);
        v.setUint16(e + 8, 0, true);
        v.setUint8(e + 10, 0);
      }
      view().setUint32(out, written, true);
      return OK;
    },
    path_create_directory(fd, p, n) {
      const path = resolve(fd, p, n);
      if (path === null) return EBADF;
      if (dirs.has(path) || files.has(path)) return EEXIST;
      if (!dirs.has(parent(path))) return ENOENT;
      dirs.add(path);
      return OK;
    },
    path_remove_directory(fd, p, n) {
      const path = resolve(fd, p, n);
      if (path === null) return EBADF;
      if (!dirs.has(path)) return files.has(path) ? ENOTDIR : ENOENT;
      for (const q of [...dirs, ...files.keys()]) if (q !== path && q.startsWith(path + "/")) return 55;   // ENOTEMPTY
      dirs.delete(path);
      return OK;
    },
    path_rename(fd, p, n, fd2, p2, n2) {
      const from = resolve(fd, p, n), to = resolve(fd2, p2, n2);
      if (from === null || to === null) return EBADF;
      if (!files.has(from)) return dirs.has(from) ? ENOSYS : ENOENT;
      if (dirs.has(to)) return EISDIR;
      if (!dirs.has(parent(to))) return ENOENT;
      files.set(to, files.get(from));
      files.delete(from);
      changed.add(from);
      changed.add(to);
      return OK;
    },
    path_unlink_file(fd, p, n) {
      const path = resolve(fd, p, n);
      if (path === null) return EBADF;
      if (dirs.has(path)) return EISDIR;
      if (!files.delete(path)) return ENOENT;
      changed.add(path);
      return OK;
    },
  };
  // any other call: "not supported", so a module that needs more says so instead of failing to load
  w.imports = { wasi_snapshot_preview1: new Proxy(calls, { get: (t, k) => t[k] || (() => ENOSYS) }) };
  return w;
}

const VaultCore = (() => {
  const KEY = "vfs:", PATH = "/vault/passwords.vault";
  const fs = Wasi(), enc = new TextEncoder(), dec = new TextDecoder();
  let x = null, ready = null;

  const toB64 = b => { let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); };
  const fromB64 = s => { const t = atob(s), b = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i); return b; };

  async function persist() {
    if (!fs.changed.size) return;
    const set = {}, gone = [];
    for (const p of fs.changed) { const d = fs.files.get(p); if (d) set[KEY + p] = toB64(d); else gone.push(KEY + p); }
    fs.changed.clear();
    if (gone.length) await browser.storage.local.remove(gone);
    if (Object.keys(set).length) await browser.storage.local.set(set);
  }

  function put(text) {
    const b = typeof text === "string" ? enc.encode(text) : text;
    const ptr = x.vault_alloc(b.length);
    const m = new Uint8Array(x.memory.buffer, ptr, b.length + 1);
    m.set(b);
    m[b.length] = 0;
    return { ptr, size: b.length };
  }
  const cstring = ptr => { const m = new Uint8Array(x.memory.buffer, ptr); return dec.decode(m.subarray(0, m.indexOf(0))); };

  async function start() {
    const all = await browser.storage.local.get(null);
    for (const [k, v] of Object.entries(all)) if (k.startsWith(KEY)) fs.put(k.slice(KEY.length), fromB64(v));
    fs.changed.clear();
    fs.mkdirs("vault");
    const { instance } = await WebAssembly.instantiateStreaming(fetch(browser.runtime.getURL("core.wasm")), fs.imports);
    x = instance.exports;
    fs.use(x.memory);
    x._initialize();
    const p = put(PATH), v = put(browser.runtime.getManifest().version);
    x.vault_start(p.ptr, v.ptr);
    x.vault_free(p.ptr, p.size);
    x.vault_free(v.ptr, v.size);
    setInterval(() => x.vault_tick(), 60000);   // locks after 15 minutes without a request
  }

  async function ask(message) {
    await (ready = ready || start());
    const req = put(JSON.stringify(message));
    let text = '{"ok":false,"error":"out of memory"}';
    try {
      const n = x.vault_request(req.ptr, req.size);
      if (n) text = dec.decode(new Uint8Array(x.memory.buffer, x.vault_reply(), n));
      x.vault_done();
    } finally {
      x.vault_free(req.ptr, req.size);
    }
    await persist();
    return JSON.parse(text);
  }

  // another manager's export (Bitwarden JSON or CSV, others' CSV), as its bytes; a Bitwarden export protected by a file
  // password takes it in password (none yet: ask says it is wanted, as after a wrong one)
  async function importBytes(data, password) {
    await (ready = ready || start());
    const b = put(new Uint8Array(data)), p = password ? put(password) : null;
    let got = 0;
    try {
      got = x.vault_import(b.ptr, b.size, p ? p.ptr : 0);
    } finally {
      x.vault_free(b.ptr, b.size);
      if (p) x.vault_free(p.ptr, p.size);
    }
    const report = cstring(x.vault_report());
    await persist();
    return { ok: got === 1, ask: got === 2, report };
  }

  // the vault file itself: bring one in (the first vault here), a copy out, another one in for a merge
  async function vaultFile() { await (ready = ready || start()); return fs.get(PATH); }
  async function putFile(path, data) { await (ready = ready || start()); fs.put(path, data); await persist(); }
  async function dropFile(path) { await (ready = ready || start()); fs.drop(path); await persist(); }

  return { ask, importBytes, vaultFile, putFile, dropFile, PATH };
})();
