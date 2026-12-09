# vault

A local-first, post-quantum password manager built to give an individual maximum control over their own passwords:
everything lives in one encrypted file on your own devices, with no cloud, no account, no subscription, no telemetry,
and no network code at all (proven on every build by `test/offline_rules.sh`).

The file (format 4, `vaultv4`, fully documented in `FORMAT.md` so you are never locked into this program) holds
Bitwarden's JSON export format padded to 16 KiB multiples inside XChaCha20-Poly1305, under a random 256-bit data key
wrapped by parallel 4-lane Argon2id (256 MiB, 3 passes, 4 lanes; optional 256-bit keyfile). A 256-bit post-quantum
ML-KEM-1024 recovery code, once made, opens the file alone if the master password is forgotten and survives routine
master password changes. Every save writes a backup, then a new file that is read back before it replaces the old one; a
damaged file opens from its newest good backup. This is vault 0.8.1, with a built-in Vault Secure Keyboard across
Android, iOS/iPadOS, and Linux `vault-gui` (default on phones, optional `Ctrl+B` on desktop, 1-tap switch to the
system default keyboard anytime, cryptographic key shuffle, and dedicated Crockford Base32 recovery mode), offline
Password Health Audit (`vault audit`, GUI `Ctrl+H`, Android Menu > Password health audit, Firefox Health), GUI and
Android 256-bit keyfile support, live TOTP remaining-seconds bars, bit-for-bit reproducible builds, and dual classical +
post-quantum release signatures.

The core is C23 with no library beyond the C library (plus POSIX threads for parallel Argon2id on Unix): vault.c (the
file), crypto.c (symmetric primitives and parallel Argon2id), crypto_pq.c (SHA-3, SHAKE, ML-KEM-1024), json.c (JSON and
page-locked secret buffers), tools.c (address matching, import and export, EFF Large Wordlist passphrase and password
generator, authenticator codes), nfc.c (Unicode NFC normalization), session.c (the requests every app makes) and
selftest.c (the self-test each app runs on its device). Every front end uses this one core.

FORMAT.md describes the vault file for anyone writing their own reader. THREATS.md says what vault protects and what it
does not.

## Front ends

| front end | folder | status |
| --- | --- | --- |
| terminal program `vault` | cli.c | Linux, one static binary that needs nothing installed; builds on a Mac with one cc line (ios/BUILD-ON-MAC.md) |
| window `vault-gui` | gui.c, peers/ | Linux, with SDL3, FreeType and Fontconfig |
| Firefox extension | firefox/ | desktop Firefox through the terminal program (native messaging); Firefox for Android holds its own vault, with the core compiled to WebAssembly (firefox/BUILD-WASM.txt) |
| Android app | android/ | Android 7 and up; autofill from Android 8, fingerprint unlock from Android 9 |
| iPhone and iPad app | ios/ | source only: built and tested in the iOS Simulator on GitHub's macOS runners (.github/workflows/apple.yml). To run it on a device you build and sign it yourself with an Apple developer account (ios/BUILD-ON-MAC.md) |

All of them open the same vault file, so a copy moves between devices by any means you like. README.txt is the short
guide shipped beside the programs.

peers/ holds the files the window shares with other programs: the C compiler flags (c23.mk), a small SDL3 view layer
(ctg) and the color palette from which tools/palette.c writes each platform's palette file. A computer that keeps
them elsewhere names them in a local.mk beside the Makefile (C23_MK, CTG, UI, PALETTE_JSON; it may set ANDROID_HOME and
JAVA_HOME too).

## Building

On Linux, with GCC 15 or later (C23 with `#embed`) and the development files of SDL3, FreeType and Fontconfig:

    make                  # build/vault and build/vault-gui
    make install          # both into .local/bin in your home directory, and a desktop entry

The Android app needs the Android SDK (platform 36, build-tools 37.0.0), NDK 30.0.16248370 and a JDK 17, found
through ANDROID_HOME and JAVA_HOME:

    make android          # build/android/vault.apk, arm64-v8a and armeabi-v7a
    make android-emulator # an x86-64 build for the emulator

It is signed with a debug key made on the first build and kept outside the tree, in .local/share/vault in your home
directory.

The extension's WebAssembly core: `make firefox/core.wasm`, with a clang that targets wasm32-wasip1, wasi-libc and its
compiler-rt (firefox/BUILD-WASM.txt). To try the extension unpacked, load firefox/manifest.json in Firefox's
about:debugging, then run `build/vault firefox` once so Firefox can find the program. Release builds of Firefox only
install extensions signed by Mozilla.

The iPhone app, on a Mac with Xcode: `sh ios/build-sim.sh` builds the app and its AutoFill extension for the simulator
with no project file, runs both test programs inside an iPhone simulator, then installs and launches the app.
`sh ios/ui-test.sh` runs Apple's UI tests (it needs XcodeGen and jq).

## Testing

    make check

runs every test on Linux and stops at the first failure. Each step prints its name with PASS and a count, or FAIL
lines naming what broke. Besides the build tools above it needs OpenSSL's libcrypto and the reference `argon2` command
(both used as oracles), Firefox (run headless, offline, on a scratch profile), jq, a JDK 17 (javac) and the
WebAssembly tools; pass NDK_BIN=/usr/bin to use the system's clang for WebAssembly. The last step plants faults in
copies of the code (test/mutants.sh) and checks that a test catches each one, which takes the longest.

One test file is not in this repository: a password-protected export made by a Bitwarden client, which is Bitwarden's
GPL-3.0 test data (test/bitwarden/SOURCE.txt says where it comes from). The checks that use it print SKIP; put the file
in test/bitwarden/ and they run.

The workflows in .github/workflows run `make check` on Linux and the iPhone build, its tests in the simulator and
Apple's UI tests on macOS, for every push to main. Each run's logs, screenshots and crash reports go to the branches
ci-linux and ci-apple.

What the tests check:

- crypto_test: the published test vectors of every primitive (RFC 8439, RFC 9106, RFC 7693, FIPS 180-4, the XChaCha
  draft, RFC 7914, RFC 5869, FIPS 197 with SP 800-38A, NIST's ACVP vectors for SHA-3 and ML-KEM-1024, and Bitwarden's own
  vectors for its key derivation); oracle and poly_edge: the primitives against OpenSSL, edge cases included;
  argon_ref.sh: Argon2id against the reference command at the vault's own setting.
- nfc_test: Unicode's NormalizationTest.txt.
- vault_test: files damaged at every byte, cut short and killed mid-save; two programs saving at once; merging; the
  trash; password changes and recovery codes; the session requests the apps make; address matching against Bitwarden's
  rules (test/match_cases.tsv); imports from Bitwarden, Firefox, Chrome, KeePassXC, LastPass and 1Password;
  authenticator codes against RFC 6238; the sample vaults of older versions (test/golden) still open.
- qc_cases: an independent set of cases (test/qc), each judged by its own rule.
- apple.sh: the core's Apple code paths compiled on Linux.
- android/test: the Android app's sign-in form reading, its own windows kept out of other autofill services, the
  built-in secure keyboard layout/shuffle/IME-suppression invariants (Android and iOS), and the no-keyboard case,
  checked from the sources without a phone.
- offline_rules.sh: no app asks for the network and no code reaches for it.
- docs_check.sh: no stale or mismatched release-key fingerprints in documentation, Android pinned-browser docs match
  `android/src/org/jste/vault/Form.java`, and `wasm.c` exports only `vault_*` symbols.
- repro.sh: every shipped file (the terminal program, the window, the WebAssembly core, the extension and its source
  zip, the unsigned Android app) built twice from clean in two folders comes out the same, byte for byte, and names no
  folder of the computer that built it.
- cli.sh and gui_test: the terminal program on a pseudo-terminal and the window headless, screen by screen.
- foxtest: the extension in a real headless Firefox: filling, saving a new login, the popup, its own vault.
- mutants.sh and foxmut.sh: planted faults, each caught by the test that guards it.
- ios/UITests (on macOS): the app's screens from a fresh install, Face ID, AutoFill in Safari, Files import and export,
  recovery codes.

## How to check a download

A release holds `vault`, `vault-gui`, `vault-android.apk`, `vault-firefox-VERSION.xpi`, `README.txt`, `SHA256SUMS`,
`SHA256SUMS.sig` and `SHA256SUMS.pq.sig`. The single source of truth for the release keys is `release-key/public.txt`
in this repository: take that file from here, not from the download (a key that came with the files proves nothing).
`release-key/public.txt` lists three keys (fingerprints are not duplicated here so docs cannot drift from it):

- the checksum key (`ssh-ed25519` line), which signs `SHA256SUMS` into `SHA256SUMS.sig` (`ssh-keygen -lf` shows its
  fingerprint);
- the post-quantum checksum key (`ssh-mldsa44-ed25519` line), which signs `SHA256SUMS` into `SHA256SUMS.pq.sig`
  (ML-DSA-44 and Ed25519 together; a forger has to break both; checking it needs OpenSSH 10.6 or later);
- the Android signing certificate (`SHA256:` line in `release-key/public.txt`).

In the folder with the downloaded files and `public.txt`:

```sh
grep '^ssh-ed25519 ' public.txt | sed 's/^/vault namespaces="file" /' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I vault -n file -s SHA256SUMS.sig < SHA256SUMS
grep '^ssh-mldsa44-ed25519 ' public.txt | sed 's/^/vault namespaces="file" /' > allowed_signers_pq
ssh-keygen -Y verify -f allowed_signers_pq -I vault -n file -s SHA256SUMS.pq.sig < SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

Each `ssh-keygen` must say `Good "file" signature for vault`; the last must say `OK` for each file you have. Anything else:
do not use the files. With the Android SDK's build tools, the app's own signature:

```sh
apksigner verify --verbose --print-certs vault-android.apk
```

must print `Number of signers: 1`, and each line `... certificate SHA-256 digest:` must end in the certificate's SHA-256
above (in lower case, without the colons). `release/verify.sh FOLDER public.txt [APKSIGNER_JAR]` runs the same checks
(both signatures: it fails if either fails) and also fails on a file in the folder that `SHA256SUMS` does not list.

Updates: vault never updates itself. Android installs a new `vault-android.apk` over an old one only if both carry the
same signing key, so it refuses an update signed by anyone else; vault adds no check of its own. A build signed with
another key must be uninstalled first, and that deletes the vault on the phone: save a copy elsewhere first. Firefox
installs the extension only as Mozilla signed it.

## Known limits

THREATS.md has the whole list. In short, vault does not protect against:

- malicious software on the device while the vault is open, or someone who can unlock the device while vault is open;
- a weak or reused master password: a copied file can be attacked offline, and Argon2id slows guessing but cannot stop
  it;
- a forgotten master password when no recovery code was made, or a recovery code someone else finds;
- swap written to disk unencrypted: the open vault and temporary secret buffers are page-locked (`mlock`, `MADV_DONTDUMP`,
  `MADV_WIPEONFORK`) as far as the system allows one program, and Argon2id's 256 MiB workspace is marked non-dumpable
  and wipe-on-fork, though not `mlock`ed;
- the apps' own text fields and key stores, which hold the master password as Java, Objective-C or JavaScript strings
  that cannot be wiped;
- losing the only device that holds the vault: keep a copy elsewhere (vault says when one is due);
- coarse vault size in 16 KiB buckets (format 4 pads plaintext to 16 KiB multiples to hide exact size and single edits).

A login is offered on its own host and the hosts under it, with no Public Suffix List: a login saved for
login.example.com is not offered on www.example.com. The iPhone's AutoFill unlocks only with the key kept in the
Keychain behind Face ID, as an extension has too little memory for the key derivation. On Android, four browsers'
signing certificates are currently pinned in `android/src/org/jste/vault/Form.java` (Chrome, Firefox, Samsung Internet,
and HeyTap's browser); the other listed browsers remain unpinned until their signing certificates are added, so web logins are offered only in
those four pinned browsers (any other app receives only its own `androidapp://` logins).

## Reporting a security problem

Please report it privately: on this repository's GitHub page, Security, then "Report a vulnerability" (a private
security advisory). Do not open a public issue for it. Say what you found, how to reproduce it and which version.

## References

- Argon2: A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, RFC 9106, "Argon2 Memory-Hard Function for Password
  Hashing and Proof-of-Work Applications", 2021.
- ChaCha20 and Poly1305: Y. Nir, A. Langley, RFC 8439, "ChaCha20 and Poly1305 for IETF Protocols", 2018.
- XChaCha20: S. Arciszewski, "XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305", IETF draft, 2020.
- BLAKE2b: M-J. Saarinen, J-P. Aumasson, RFC 7693, "The BLAKE2 Cryptographic Hash and Message Authentication Code
  (MAC)", 2015.
- Unicode normalization: Unicode Standard Annex #15, "Unicode Normalization Forms", Unicode 17.0.0.
- Authenticator codes: D. M'Raihi, S. Machani, M. Pei, J. Rydell, RFC 6238, "TOTP: Time-Based One-Time Password
  Algorithm", 2011.

## Licence

vault is under the Mozilla Public License 2.0: LICENSE. nfc_tables.h is derived from Unicode's data files
(UnicodeData.txt, DerivedNormalizationProps.txt) and test/unicode/NormalizationTest.txt is Unicode's own; their notice
is in LICENSE-UNICODE. wordlist_eff.h (EFF Large Wordlist, CC-BY-3.0) and common_passwords.h (SecLists top 10,000, MIT)
are generated from data/ by tools/gen_wordlists.c (build/gen_wordlists); their notices and sources are in LICENSE-WORDLISTS and
data/SOURCE.txt. test/acvp holds NIST's test vectors (test/acvp/SOURCE.txt).
