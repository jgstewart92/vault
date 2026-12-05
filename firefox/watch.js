// Sees a sign-in, a sign-up or a password change sent, and tells the extension, which offers to save or update it
// (nothing leaves this computer). Forms are seen on submit; pages without a form on the button click or Enter that sends.
"use strict";
const visible = e => e.offsetParent !== null && !e.disabled;

// Every input in a root and in the open shadow roots under it.
function inputs(root) {
  const out = [];
  const walk = node => {
    for (const e of node.querySelectorAll("*")) {
      if (e.tagName === "INPUT") out.push(e);
      if (e.shadowRoot) walk(e.shadowRoot);
    }
  };
  walk(root);
  return out;
}

// The password a person means to keep: on a change or sign-up form the new one (autocomplete=new-password, else the
// last of two that agree, else the second of current-new-confirm), on a sign-in the only one.
function chosen(fields) {
  const passwords = fields.filter(e => (e.type || "").toLowerCase() === "password" && e.value);
  if (!passwords.length) return null;
  const marked = passwords.filter(e => (e.autocomplete || "").includes("new-password"));
  if (marked.length) return marked[marked.length - 1];
  if (passwords.length >= 3) return passwords[passwords.length - 2].value === passwords[passwords.length - 1].value ? passwords[passwords.length - 1] : passwords[1];
  if (passwords.length === 2) return passwords[1];
  return passwords[0];
}

function userOf(fields, password) {
  const named = fields.find(e => /username|email/.test(e.autocomplete || "") && e.value);
  if (named) return named.value;
  const i = fields.indexOf(password);
  const text = e => ["text", "email", "tel", ""].includes((e.type || "text").toLowerCase()) && e.value;
  for (let k = i - 1; k >= 0; k--) if (text(fields[k])) return fields[k].value;
  for (let k = i + 1; k < fields.length; k++) if (text(fields[k])) return fields[k].value;
  return "";
}

let last = "";
function report(root) {
  const fields = inputs(root).filter(visible);
  const pw = chosen(fields);
  if (!pw) return;
  const user = userOf(fields, pw);
  const key = user + "\u0000" + pw.value;
  if (key === last) return;   // a submit and its click are one sign-in
  last = key;
  setTimeout(() => { last = ""; }, 3000);
  browser.runtime.sendMessage({ type: "submitted", username: user, password: pw.value }).catch(() => {});
}

document.addEventListener("submit", e => report(e.target), true);
// form-less sign-ins: the button pressed, or Enter in a password field
document.addEventListener("click", e => {
  const b = e.target.closest && e.target.closest("button, input[type=submit], input[type=button], [role=button]");
  if (b && !b.form) report(document);
}, true);
document.addEventListener("keydown", e => {
  if (e.key === "Enter" && e.target && (e.target.type || "").toLowerCase() === "password" && !e.target.form) report(document);
}, true);
