#!/bin/bash
# Negative control for foxtest's checks: each mutant must make its named check fail.
cd "$(dirname "$0")/.." || exit 2
# foxmut.sh [NAME...]: those mutants only (default all)
pass=0; fail=0; only=" $* "
mutant() {   # NAME FILE SED-EXPRESSION EXPECTED-FAIL-TEXT
  local name=$1 file=$2 expr=$3 want=$4 dir=build/mut/$1
  [ "$only" = "  " ] || [ "${only#* $name }" != "$only" ] || return 0
  rm -rf "$dir"; mkdir -p "$dir"; cp -r firefox "$dir/ext"; cp build/vault "$dir/vault"
  if [ "${file%.c}" != "$file" ]; then   # the C core: the native host (build/vault), or core.wasm for wasm.c
    mkdir -p "$dir/src"; cp ./*.c ./*.h "$dir/src/"
    sed "$expr" "$file" > "$dir/src/$file"
    if cmp -s "$file" "$dir/src/$file"; then echo "MUTANT $name: sed changed nothing"; fail=$((fail+1)); return; fi
    if [ "$file" = wasm.c ]; then   # the Makefile's own line for core.wasm, on the planted copy
      local line; line=$(make -s -B -n firefox/core.wasm | grep -F crt1-reactor.o | sed "s| wasm.c | $dir/src/wasm.c |; s|-o build/core.wasm|-o $dir/ext/core.wasm|")
      case $line in *"$dir/src/wasm.c"*"$dir/ext/core.wasm"*) ;; *) echo "MUTANT $name: no core.wasm line from make"; fail=$((fail+1)); return ;; esac
      eval "$line" || { echo "MUTANT $name: build failed"; fail=$((fail+1)); return; }
    else
      (cd "$dir/src" && cc -std=c23 -O2 -D_GNU_SOURCE -pthread -I. --embed-dir="$OLDPWD" cli.c vault.c json.c tools.c crypto.c crypto_pq.c session.c nfc.c selftest.c -lm -static-pie -o ../vault) ||
        { echo "MUTANT $name: build failed"; fail=$((fail+1)); return; }
    fi
  else
    sed -i "$expr" "$dir/ext/$file"
    if cmp -s "firefox/$file" "$dir/ext/$file"; then echo "MUTANT $name: sed changed nothing"; fail=$((fail+1)); return; fi
  fi
  timeout -k 10 900 ./build/foxtest /usr/bin/firefox "$PWD/$dir/ext" "$PWD/$dir/vault" "$PWD/$dir/work" > "$dir/log" 2>&1
  if grep -q "FAIL.*$want" "$dir/log"; then echo "caught  $name"; pass=$((pass+1)); else echo "MISSED  $name"; fail=$((fail+1)); fi
}
mutant first-password watch.js 's/^  const passwords = fields.filter(e => (e.type || "").toLowerCase() === "password" \&\& e.value);$/&\n  return passwords[0] || null;/' "a password change is offered"
mutant no-formless watch.js 's/if (b \&\& !b.form) report(document);/if (false) report(document);/' "a sign-in with no form is offered"
mutant flat-fill background.js 's/const walk = node => { for (const e of node.querySelectorAll("\*")) { if (e.tagName === "INPUT") all.push(e); if (e.shadowRoot) walk(e.shadowRoot); } };/const walk = node => { for (const e of node.querySelectorAll("*")) if (e.tagName === "INPUT") all.push(e); };/' "open shadow root fills"
mutant user-before-only background.js 's/for (let k = i + 1; k < scope.length \&\& !user; k++) if (text(scope\[k\])) user = scope\[k\];//' "a user field after the password"
mutant any-frame background.js 's/{ code, frameId: 0 }/{ code, allFrames: true }/' "frame's fields stay empty"
mutant save-no-reprompt session.c 's/if (same \&\& (problem = reprompt_problem(same, msg)))/if (same \&\& false \&\& (problem = reprompt_problem(same, msg)))/' "updating a login with re-prompt asks"
mutant fill-no-ask popup.js 's/if (item.reprompt \&\& master === undefined/if (false \&\& master === undefined/' "asks for the master password before filling"
# a copy kept elsewhere, its check, the recovery code and its printable page, in the vault inside Firefox
mutant setup-skips-copy popup.js 's/^    setupCopy();$/    unlocked();/' "making a vault ends with a copy elsewhere offered"
mutant fox-copy-unrecorded popup.js 's/  const rec = await ask({ cmd: "copied", how: "same disk"/  const rec = await ask({ cmd: "status", how: "same disk"/' "says when the last copy was saved"
mutant check-not-read background.js 's/const r = await VaultCore.ask({ cmd: "checkcopy", path: other });/const r = { ok: true, opens: false, report: "" };/' "a kept copy is checked"
mutant fox-code-no-master popup.js 's/  const master = await askAgain({ name: "a recovery code" });/  const master = "";/' "a recovery code asks the master password first"
mutant sheet-empty popup.js 's/  const sheet = el("pre", { class: "sheet" }, r.sheet || "");/  const sheet = el("pre", { class: "sheet" }, "");/' "with its page to print"
mutant sheet-on-screen popup.css 's/^\.sheet { display: none; }$//' "with its page to print"
# the extension's boundaries, each check taken out: content scripts, the popup's commands, a tab that moved, the key
mutant content-script-asks background.js 's/^  if (!ownPage(sender)) return/  if (false) return/' "a content script's request for the logins is refused"
mutant ask-any-cmd background.js 's/m.message \&\& ASKS.has(m.message.cmd) ? ask/m.message ? ask/' "the popup asks the core only what it makes"
mutant fill-moved-tab background.js 's/^    if (!m.origin || originOf(tab.url) !== m.origin) return .*$//; s/await fill(tab.id, m.origin,/await fill(tab.id, originOf(tab.url),/' "Fill after the tab moved says the page moved"
mutant wasm-full wasm.c 's/session_request(text, length, SESSION_OWN, \&reply);/session_request(text, length, SESSION_FULL, \&reply);/' "the core inside Firefox gives no vault key"
# row 17: the popup's made master password: no clipboard, Use only fills the fields, wiped after its time
mutant fox-made-clipboard popup.js 's/onclick: () => { if (made) a.value = b.value = made; }/onclick: () => { if (made) { a.value = b.value = made; navigator.clipboard.writeText(made); } }/' "no clipboard call on the setup"
mutant fox-made-use-makes popup.js 's/onclick: () => { if (made) a.value = b.value = made; }/onclick: () => { if (made) { a.value = b.value = made; make(); } }/' "Use this password fills both fields and makes no vault"
mutant fox-made-no-timer popup.js 's/    madeTimer = setInterval(() => { if (Date.now() - madeAt >= madeSeconds \* 1000) forget(true); }, 250);/    madeTimer = null;/' "after its time only Resume shows"
echo "foxtest negative control: $pass caught, $fail missed or broken"
