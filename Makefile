# The folders of other projects the build takes (the C flags, the window's view, the palette): under peers/ in the
# published tree. A computer that keeps them elsewhere names them in local.mk (not published), or on the command line.
# The Android SDK and NDK and a JDK come from ANDROID_HOME, ANDROID_NDK_HOME and JAVA_HOME (local.mk may set them too).
-include local.mk
C23_MK ?= peers/c23.mk
CTG ?= peers/ctg
UI ?= peers/ui
PALETTE_JSON ?= peers/palette.json
$(if $(wildcard $(C23_MK)),,$(error no $(C23_MK): set C23_MK to the C flags file, and CTG, UI and PALETTE_JSON (local.mk can hold them)))
include $(C23_MK)
export C23_MK CTG UI PALETTE_JSON ANDROID_HOME ANDROID_SDK_ROOT ANDROID_NDK_HOME JAVA_HOME
VERSION := 0.8.1
# The Firefox extension as Mozilla signed it, for its version in manifest.json (test/signed.sh: the same code)
EXT_VERSION := $(shell jq -r .version firefox/manifest.json)
SIGNED := firefox/signed/vault-$(EXT_VERSION).xpi
CORE := vault.c json.c tools.c crypto.c crypto_pq.c session.c nfc.c selftest.c
# selftest.c carries the sample vaults and the address table inside it (#embed)
EMBEDDED := test/match_cases.tsv $(wildcard test/golden/*.vault)
HEADERS := vault.h json.h tools.h crypto.h crypto_pq.h wordlist_eff.h common_passwords.h session.h nfc.h nfc_tables.h selftest.h $(EMBEDDED)
# Portable: no -march (any x86-64 runs it), hardened, and `vault` fully static so it needs nothing on the computer.
CFLAGS += $(C23_REF) $(C23_FEATURES) -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 -I.
CFLAGS += -ffile-prefix-map=$(CURDIR)=.   # the same bytes from any folder (debug info names files from here, not by full path)
GUI_PKGS := sdl3 freetype2 fontconfig
TESTFLAGS := $(C23_STD) $(C23_FEATURES) $(C23_FP) -O1 -g -Wall -Wextra -Werror -I. -fsanitize=address,undefined -fno-sanitize-recover=all -ftrivial-auto-var-init=pattern

.PHONY: all check install bundle clean android android-emulator upload take-signed sign-test sign pq-key env
all: build/vault build/vault-gui

build:
	mkdir -p build

build/vault: cli.c $(CORE) $(HEADERS) | build
	$(CC) $(CFLAGS) -pthread cli.c $(CORE) -lm -static-pie -Wl,-z,now -Wl,-z,relro -o $@.new   # all of the GOT read-only after start
	mv -f $@.new $@

build/vault-gui: gui.c $(CORE) $(HEADERS) $(CTG)/view.c $(CTG)/view.h $(UI)/esc2.h | build
	$(CC) $(CFLAGS) -pthread -I$(CTG) -I$(UI) $(shell pkg-config --cflags $(GUI_PKGS)) gui.c $(CORE) $(CTG)/view.c \
	    $(shell pkg-config --libs $(GUI_PKGS)) -lm -Wl,-z,now -Wl,-z,relro -o $@.new   # bound at start: no lazy binding spills a secret
	mv -f $@.new $@

build/crypto_test: test/crypto_test.c crypto.c crypto_pq.c crypto.h crypto_pq.h | build
	$(CC) $(TESTFLAGS) -pthread test/crypto_test.c crypto.c crypto_pq.c -o $@
build/oracle: test/oracle.c crypto.c crypto_pq.c crypto.h crypto_pq.h | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -pthread -Wall -Wextra -I. test/oracle.c crypto.c crypto_pq.c -lcrypto -o $@
build/poly_edge: test/poly_edge.c crypto.c crypto.h | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -pthread -Wall -Wextra -I. test/poly_edge.c crypto.c -lcrypto -o $@
build/argon_print: test/argon_print.c crypto.c crypto.h | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -pthread -Wall -Wextra -I. test/argon_print.c crypto.c -o $@
build/vault_test: test/vault_test.c $(CORE) $(HEADERS) $(wildcard test/bitwarden/*.json) test/old/short8.h | build
	$(CC) $(TESTFLAGS) -pthread test/vault_test.c $(CORE) -lm -o $@
build/nfc_test: test/nfc_test.c nfc.c nfc.h nfc_tables.h crypto.c crypto.h | build
	$(CC) $(TESTFLAGS) -pthread test/nfc_test.c nfc.c crypto.c -o $@
# The sample vaults of test/golden/, made once and kept: build/golden DIR now|typed (tools/golden.c says how each was made)
build/golden: tools/golden.c $(CORE) $(HEADERS) | build
	$(CC) $(TESTFLAGS) -pthread tools/golden.c $(CORE) -lm -o $@
# Extra cases kept in test/qc, built as the programs are: some bound a time
build/qc_cases: test/qc_cases.c $(CORE) $(HEADERS) | build
	$(CC) $(CFLAGS) -pthread test/qc_cases.c $(CORE) -lm -o $@
# the terminal program with ASan and UBSan, for cli.sh's prompt rows (a read or write past what was typed shows)
build/vault-asan: cli.c $(CORE) $(HEADERS) | build
	$(CC) $(filter-out -D_FORTIFY_SOURCE=3,$(CFLAGS)) -pthread -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all cli.c $(CORE) -lm -o $@

# Colors only from one palette on every platform. tools/palette.c (build/palette) makes Android's, the iPhone's and
# the extension's palette files from PALETTE_JSON (the window takes palette.h from UI through ctg's view.h); ctg's
# palette_check finds a color written anywhere else (marked exceptions only where a color is a picture or paper).
PALETTE_MADE := android/src/org/jste/vault/Palette.java android/res/values/palette.xml ios/Shared/Palette.h firefox/palette.css
PALETTE_SRC := $(filter-out $(PALETTE_MADE),gui.c $(wildcard android/src/org/jste/vault/*.java android/res/*/*.xml ios/App/*.m \
    ios/Shared/*.[mh] ios/AutoFill/*.m firefox/*.css firefox/*.html firefox/popup.js firefox/background.js firefox/watch.js))
build/palette: tools/palette.c json.c json.h crypto.c crypto.h | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -pthread -Wall -Wextra -Werror -I. tools/palette.c json.c crypto.c -o $@
build/apkcmp: tools/apkcmp.c | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -Wall -Wextra -Werror tools/apkcmp.c -o $@
build/gen_wordlists: tools/gen_wordlists.c | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -Wall -Wextra -Werror tools/gen_wordlists.c -o $@
build/palette_check: $(CTG)/test/palette_check.c | build
	$(CC) $(C23_STD) -O2 -Wall -Wextra -Werror $< -o $@

build/ptyrun: test/ptyrun.c | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O2 -Wall -Wextra -Werror test/ptyrun.c -o $@
build/gui_test: test/gui_test.c gui.c $(CORE) $(HEADERS) $(CTG)/view.c | build
	$(CC) $(C23_STD) $(C23_FEATURES) $(C23_FP) -O1 -g -pthread -Wall -Wextra -Werror -I. -I$(CTG) -I$(UI) $(shell pkg-config --cflags $(GUI_PKGS)) \
	    test/gui_test.c $(CORE) $(CTG)/view.c $(shell pkg-config --libs $(GUI_PKGS)) -lm -o $@
build/foxtest: test/foxtest.c $(CORE) $(HEADERS) $(wildcard test/bitwarden/*.json) | build
	$(CC) $(C23_STD) $(C23_FEATURES) -O1 -g -Wall -Wextra -Werror -I. test/foxtest.c $(CORE) -lm -lpthread -o $@

# WebAssembly (WASI), with the Android NDK's clang and Arch's wasi-libc and wasi-compiler-rt: the core for Firefox where
# no vault program can run (Firefox for Android), loaded by firefox/wasi.js, and its tests, run inside Firefox by foxtest.
NDK_BIN := $(or $(ANDROID_NDK_HOME),$(or $(ANDROID_HOME),$(ANDROID_SDK_ROOT))/ndk/30.0.16248370)/toolchains/llvm/prebuilt/linux-x86_64/bin
WASI_ROOT := /usr/share/wasi-sysroot
WASI_RT := $(firstword $(wildcard /usr/lib/clang/*/lib/wasm32-unknown-wasip1/libclang_rt.builtins.a))
WASM_CC = $(NDK_BIN)/clang --target=wasm32-wasip1 --sysroot=$(WASI_ROOT) -std=c2x -D_GNU_SOURCE -O2 -ffp-contract=off -Wall -Wextra -Werror -I. \
    -nostartfiles -nodefaultlibs -Wl,-z,stack-size=1048576
firefox/core.wasm: wasm.c $(CORE) $(HEADERS) | build
	@test -x $(NDK_BIN)/clang || { echo "no $(NDK_BIN)/clang: set ANDROID_NDK_HOME to the Android NDK (or ANDROID_HOME to an SDK with ndk/30.0.16248370)" >&2; exit 1; }
	$(WASM_CC) -mexec-model=reactor $(WASI_ROOT)/lib/wasm32-wasip1/crt1-reactor.o wasm.c $(CORE) -lc $(WASI_RT) -o build/core.wasm
	cp build/core.wasm $@.new && mv $@.new $@   # built under its own name: the module's name section holds it
build/crypto_test.wasm: test/crypto_test.c crypto.c crypto_pq.c crypto.h crypto_pq.h | build
	$(WASM_CC) $(WASI_ROOT)/lib/wasm32-wasip1/crt1-command.o test/crypto_test.c crypto.c crypto_pq.c -lc $(WASI_RT) -o $@
build/vault_test.wasm: test/vault_test.c $(CORE) $(HEADERS) $(wildcard test/bitwarden/*.json) test/old/short8.h | build
	$(WASM_CC) -D_WASI_EMULATED_PROCESS_CLOCKS $(WASI_ROOT)/lib/wasm32-wasip1/crt1-command.o test/vault_test.c $(CORE) \
	    -lwasi-emulated-process-clocks -lc $(WASI_RT) -o $@

# Every promise tried: vectors, OpenSSL and the argon2 tool as oracles, the vault's reliability under damage, kills and
# races, the command on a terminal, the window headless, the extension in a real (headless, offline) Firefox, mutants.
check: build/palette build/palette_check build/apkcmp build/vault build/vault-asan build/vault-gui build/crypto_test build/oracle build/poly_edge build/argon_print build/vault_test build/ptyrun build/gui_test build/foxtest \
    build/nfc_test build/qc_cases firefox/core.wasm build/vault_test.wasm build/crypto_test.wasm
	rm -f build/check-passed
	./build/palette --check $(PALETTE_JSON)
	./build/palette_check $(PALETTE_SRC)
	cd build && VAULT_TEST_ROOT=$(CURDIR) ./crypto_test   # from elsewhere, as the iOS Simulator starts it
	./build/nfc_test test/unicode/NormalizationTest.txt
	./build/oracle
	./build/poly_edge
	sh test/argon_ref.sh
	./build/vault_test
	./build/qc_cases test/qc
	sh test/apple.sh
	sh android/test/form_check.sh
	sh android/test/window_check.sh
	sh android/test/keyboard_check.sh
	sh android/test/secure_keyboard_check.sh
	sh android/test/setup_check.sh
	sh test/offline_rules.sh $(CURDIR) "-I$(CTG) -I$(UI) $(shell pkg-config --cflags $(GUI_PKGS))"
	sh test/docs_check.sh $(CURDIR)
	sh test/repro.sh
	sh test/cli.sh
	./build/gui_test
	./build/foxtest /usr/bin/firefox $(CURDIR)/firefox $(CURDIR)/build/vault $(CURDIR)/build/fox
	if [ -f $(SIGNED) ]; then sh test/signed.sh $(SIGNED) firefox && ./build/foxtest /usr/bin/firefox $(CURDIR)/$(SIGNED) $(CURDIR)/build/vault $(CURDIR)/build/fox-signed; fi
	sh test/mutants.sh
	rm -rf build/checked && sh release/srctree.sh build/checked && sh release/treesum.sh build/checked > build/check-passed.new
	rm -rf build/checked && mv build/check-passed.new build/check-passed   # release/sign.sh builds only a tree that sums the same

# The Android app (android/build.sh: the Android NDK, the SDK and a JDK, found through ANDROID_HOME and
# ANDROID_NDK_HOME): phones, and the x86-64 emulator.
android:
	sh android/build.sh phone
android-emulator:
	sh android/build.sh emulator

# The folder to copy to a USB stick: the static command, the window, the Firefox extension, the Android app when built,
# an empty vault-data.
bundle: build/vault build/vault-gui
	@test -f $(SIGNED) || { echo "no bundle: the extension $(EXT_VERSION) is not signed yet (make upload, Mozilla signs it, its file goes to $(SIGNED)); Firefox's release version refuses an unsigned one" >&2; exit 1; }
	sh test/signed.sh $(SIGNED) firefox
	rm -rf build/bundle && mkdir -p build/bundle/vault/vault-data build/bundle/vault/firefox
	cp build/vault build/vault-gui README.txt build/bundle/vault/
	if [ -f build/android/vault.apk ]; then cp build/android/vault.apk build/bundle/vault/vault-android.apk; fi
	cp $(SIGNED) build/bundle/vault/firefox/vault.xpi
	cd build/bundle/vault && /usr/bin/find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS

# What Mozilla signs: the extension as a file, and, since core.wasm is compiled, its source and how to build it. Both
# zips come out the same bytes from any folder at any time (test/repro.sh): fixed file times (1980, UTC), names in C
# order, no extra fields, no folder entries.
upload: firefox/core.wasm
	rm -rf build/upload && mkdir -p build/upload/xpi build/upload/source/test/golden
	cd firefox && cp manifest.json *.js *.html *.css *.svg *.wasm ../build/upload/xpi/
	cp wasm.c $(CORE) $(filter-out $(EMBEDDED),$(HEADERS)) LICENSE-WORDLISTS firefox/BUILD-WASM.txt build/upload/source/
	cp test/match_cases.tsv build/upload/source/test/ && cp test/golden/*.vault build/upload/source/test/golden/
	sha256sum firefox/core.wasm | sed 's| .*|  core.wasm|' > build/upload/source/core.wasm.sha256
	chmod 644 $$(/usr/bin/find build/upload/xpi build/upload/source -type f) && \
	    touch -d @315532800 $$(/usr/bin/find build/upload/xpi build/upload/source -type f)
	cd build/upload/xpi && TZ=UTC zip -q -X -D ../vault-$(EXT_VERSION).xpi $$(/usr/bin/find . -type f | LC_ALL=C sort)
	cd build/upload/source && TZ=UTC zip -q -X -D ../vault-$(EXT_VERSION)-source.zip $$(/usr/bin/find . -type f | LC_ALL=C sort)
	rm -rf build/upload/xpi build/upload/source
	@ls -l build/upload
	@echo "Next, by hand (one upload): addons.mozilla.org > Developer Hub > My Add-ons > Vault > Upload New Version >"
	@echo "  \"On your own\" > Select a file: $(CURDIR)/build/upload/vault-$(EXT_VERSION).xpi > Continue; asked for source"
	@echo "  code: Yes, attach $(CURDIR)/build/upload/vault-$(EXT_VERSION)-source.zip > Continue; Submit Version."
	@echo "  When Mozilla has signed it: Download the signed file (it lands in $(DOWNLOADS)), then: make take-signed"

# release/sign.sh and release-key/make-pq-key.sh end to end with throwaway keys (a few minutes: it builds the release three times)
sign-test: build/ptyrun
	sh test/sign_test.sh

# The release, signed with the release keys (their passphrases asked at the terminal): release/sign.sh
sign:
	sh release/sign.sh

# The post-quantum checksum key, made once at the signing sitting (its new passphrase asked at the terminal; its public
# half appended to release-key/public.txt, which make check does not sum): release-key/make-pq-key.sh
pq-key:
	sh release-key/make-pq-key.sh

# The folders above as shell lines, for a script run by hand (tools/env.sh reads them)
env:
	@printf "export %s='%s'\n" C23_MK '$(abspath $(C23_MK))' CTG '$(abspath $(CTG))' UI '$(abspath $(UI))' PALETTE_JSON '$(abspath $(PALETTE_JSON))'
	@$(foreach v,ANDROID_HOME ANDROID_SDK_ROOT ANDROID_NDK_HOME JAVA_HOME,$(if $($(v)),printf "export %s='%s'\n" $(v) '$($(v))';))

# After Mozilla signs: the newest $(DOWNLOADS)/*-$(EXT_VERSION).xpi (or .zip) copied to $(SIGNED) only if test/signed.sh
# finds it holds these sources (the download is left where it is). Mozilla's file is not part of what make check
# passed (release/treesum.sh leaves firefox/signed/ out), so make sign may follow at once.
DOWNLOADS ?= $(HOME)/Downloads
take-signed:
	@f=$$(ls -t $(DOWNLOADS)/*-$(EXT_VERSION).xpi $(DOWNLOADS)/*-$(EXT_VERSION).zip 2>/dev/null | head -1); \
	    test -n "$$f" || { echo "take-signed: no $(DOWNLOADS)/*-$(EXT_VERSION).xpi: download the signed file from addons.mozilla.org first" >&2; exit 1; }; \
	    test ! -e $(SIGNED) || { echo "take-signed: $(SIGNED) exists already: nothing done" >&2; exit 1; }; \
	    echo "take-signed: $$f, sha256 $$(sha256sum "$$f" | cut -c1-16)"; \
	    sh test/signed.sh "$$f" firefox && cp "$$f" $(SIGNED).new && mv $(SIGNED).new $(SIGNED) && echo "take-signed: kept as $(SIGNED); next: make sign"

install: build/vault build/vault-gui
	install -d $(HOME)/.local/bin $(HOME)/.local/share/applications
	install -m755 build/vault $(HOME)/.local/bin/vault.new && mv -f $(HOME)/.local/bin/vault.new $(HOME)/.local/bin/vault
	install -m755 build/vault-gui $(HOME)/.local/bin/vault-gui.new && mv -f $(HOME)/.local/bin/vault-gui.new $(HOME)/.local/bin/vault-gui
	sed 's|@BIN@|$(HOME)/.local/bin/vault-gui|g' vault.desktop.in > $(HOME)/.local/share/applications/vault.desktop.new
	mv -f $(HOME)/.local/share/applications/vault.desktop.new $(HOME)/.local/share/applications/vault.desktop
