# What vault protects, and what it does not

## It protects

- The vault file wherever it goes (a lost USB stick, a copied file, a backup in someone else's hands). The contents are
  sealed with XChaCha20-Poly1305 under a random 256-bit data key wrapped by Argon2id (256 MiB, 3 passes, 4 lanes;
  computed in parallel across 4 threads on Unix for faster unlock with unchanged per-core attacker cost): whoever has
  the file must guess the master password (and hold the optional 256-bit keyfile, if bound). On a 6-core desktop,
  unlocking takes about 150 ms in parallel while all cores together still make only ~10 guesses a second (a graphics
  card perhaps 50 to 200, an estimate). Unsealed, a format 4 file (FORMAT.md) shows only its key settings, save counter,
  save timestamp, whether a keyfile or recovery code slot exists, and a size rounded up to 16 KiB buckets (trailing
  space padding inside the XChaCha20-Poly1305 seal hides exact vault size and individual edits). Beside it, the
  backups' names show each kept save's time and number, and PATH.copies where copies went.
- A master password too easy to guess, when it is chosen: every
  front end refuses a new master password (at setup and at every change) under 12 characters (counted as Unicode
  characters after NFC), one that is mostly one character repeated or a straight run (aaaa, abcd, 4321, qwerty), or one
  matching the SecLists top 10,000 leaked passwords (exact match or with up to 6 leading/trailing digits or symbols,
  catching variants like "password1234" and "Password2026!"). The rule is one function in the core (vault_password_ok),
  so no front end can skip it. A vault keyed before 0.6.3 with a weaker master password still opens (no one is locked
  out); each unlock warns that a stronger one is due. At first setup "Make one for me" draws real English words from the
  EFF Large Wordlist (8 words with a digit, ~110 bits, LICENSE-WORDLISTS) or 20 random characters (~122 bits): shown
  only on that screen, never on the clipboard or in a file, and wiped with its fields after 5 minutes.
- Optional 256-bit keyfile (--keyfile FILE / VAULT_KEYFILE; `vault keyfile-new FILE`): hashes the keyfile with
  BLAKE2b-256 and mixes it into Argon2id's `secret` parameter (format 4 slot kind 4). An attacker who copies only the
  vault file without the keyfile faces 256 bits of missing key material regardless of the password.
- A forgotten master password, once a recovery code was made: a format 4 recovery code carries 256 random bits plus a
  24-bit typo check (56 Crockford base32 characters) and derives an ML-KEM-1024 (FIPS 203) post-quantum keypair via
  Argon2id. Only the public encapsulation key is stored in the vault, so changing the master password rotates the data
  key AND automatically re-wraps it for the printed recovery code (the sheet keeps working across routine password
  changes while old master passwords + old backups stay locked out). Guessing the code from the file faces 256 bits of
  entropy plus Argon2id plus ML-KEM-1024. Legacy format 2 (144-bit) recovery codes remain readable for compatibility.
- The vault against damage: a checksum tells a damaged file before any password is asked, a save is written beside the
  vault, read back and renamed over it, so a cut at any moment leaves the old vault or the new one whole, and every save
  keeps a backup that opens when the vault does not. A damaged file is kept beside the vault before anything is written
  over it, and a file vault cannot read for another reason (a newer version wrote it) is left as it is.
- A Bitwarden export protected by a file password, while it comes in: its file password is asked by
  vault, never kept, and wiped in C after use (in the apps it passes a moment as a Java string, NSString or JavaScript
  string, as the master password does, below); the export's MAC (HMAC-SHA-256) is checked in constant time before
  anything is decrypted, so a changed file is refused, not read; its key settings are bounded as Bitwarden's own
  importer bounds them (PBKDF2 at most 2,000,000 iterations, Argon2id at most 10 passes, 1 GiB and 16 lanes) before
  any key is made, so a crafted file cannot make the import hash for hours or ask for terabytes; and AES-256 is
  computed without lookup tables (the S-box on bit planes), so its time and memory accesses do not depend on the key or
  the data. The opened export lives in locked memory and is wiped once imported. The export file itself stays where
  Bitwarden wrote it, behind its file password alone: vault says to delete it.
- Your data from the network: no app of vault has a network permission or a network call, and its tests fail if one
  ever gains one (test/offline_rules.sh). Nothing is sent anywhere; a self-test report leaves only when you send it.
- Copies: a password copied is cleared from the clipboard after 30 seconds, kept off other devices (iPhone), marked
  sensitive (Android) or kept out of the clipboard history (KDE).
- A secret that leaked, once changed: a new master password or recovery code gives the vault a new key, so someone who
  holds the old secret and a file made before reads only that file, never what is saved after. A damaged vault never
  opens from an older backup with the old secret while a newer backup opens only with the new one, and another
  program's save of the vault never brings a replaced code back.
- Logins on the wrong site: a login fills only on its own address by its rule (never a sibling site under a shared
  suffix such as github.io, never an https login on a plain-http page), in the page's top frame (the browser extension
  checks the frame; the program itself fills by item), and an item marked so asks for the master password again before
  its secrets are shown, copied or filled. On Android, an app gets a login only by its own package name (another
  app's look-alike name or a site it claims for its fields gets none), and the search under a field says which app or
  site asks and fills a login saved for another only after "Fill anyway". A regular-expression rule is answered in time linear in the address,
  whatever the pattern, after a compile bounded in steps.
- An unattended terminal: the vault locks after 15 minutes without input (on a clock a change of the time does not
  move), and a new recovery code, a new master password or an export asks the master password first: in the terminal,
  the window, the session the apps and the extension use (a new code or an export without it is refused there), and
  so in Android, the iPhone and the extension's own vault (tested on Android devices and in the iPhone simulator).
- Guessing at the lock screen of a device whose files can't be copied off (a phone without root, its backups off):
  after 5 wrong master passwords or recovery codes in a row, each further try waits first, 30 s, doubling, at most 1
  hour, and the screen says when the next try may be. One rule in the C core (session.c) for the terminal, the window,
  Android, the iPhone and both ways of the extension; a right secret ends the
  count, and fingerprint and Face ID keep the platform's own lockouts (an unlock by them is not held back). The count
  and the clocks of the last wrong try are kept in PATH.wait beside the vault, outside it: the file only says how long
  to wait, so changing it can lengthen the wait or end it, never open the vault. The wait counts on two clocks, the
  date and one counting from the device's start: setting the date forward does not end it until the device is
  restarted (a restarted phone asks its own PIN first).
- Keyboard snooping on phones and optional click-only entry on desktop: Android and iPhone/iPad include Vault's own
  in-app secure keyboard for secret fields (master password, setup, recovery code, password changes, ask-again prompts,
  and secret entry fields), enabled by default with a 1-tap switch to the device's system default keyboard (and a
  persistent Menu toggle). On Android, `setShowSoftInputOnFocus(false)` keeps third-party keyboard apps (Gboard,
  Samsung Keyboard, SwiftKey, etc.) completely detached from secret fields while keeping hardware USB keyboards working;
  every key filters obscured touches (anti-tapjacking), disables key-magnifier popups, haptics, and key sounds, and
  never emits IME IPC. On iOS/iPadOS, `UITextField.inputView` replaces system and third-party keyboards and clears the
  QuickType shortcut bar. Both phones and Linux `vault-gui` (where the system keyboard stays default and `Ctrl+B` or
  clicking `Vault keyboard` opens the in-window keyboard) provide a full 95-character printable ASCII layout (QWERTY +
  number row + Symbols), a dedicated Crockford Base32 layout for 56-character recovery codes, and optional cryptographic
  key shuffling (`SecureRandom` / `SecRandomCopyBytes` / `random_bytes`) to resist smudge analysis and shoulder-surfing.
  In `vault-gui`, mouse clicks insert directly into the active field with zero OS keystroke events, defeating pure
  keystroke-hook loggers.
- The Android app's files leaving the phone by the system: no cloud backup and no device-to-device transfer of them
  (allowBackup="false", and data extraction rules for Android 12 and up, where some makers' transfers ignore
  allowBackup); the vault moves only as a copy the person saves. Another app's screen put in vault's task (StrandHogg 1):
  vault's screens keep a task of their own (taskAffinity ""; Android 11 and up also keep each app's tasks apart);
  another app's window drawn over vault's gets none of the taps made through it, and screenshots and the recent-apps
  picture show nothing unless the person allows them; StrandHogg 2 is closed only by Android 11 and up
  (which old systems to drop is a later decision). The window and the terminal program: the whole GOT read-only
  after start (-z now). test/package_check.sh reads these in the built packages.
- A web page's process taken over, inside Firefox: the extension's content script (on every page, to offer saving a
  sign-in) may only report a sign-in; the extension takes requests for logins, copies and the vault only from its own
  pages, and those only for what the popup asks. The vault inside Firefox (Firefox for Android) answers only what
  the extension needs for its own vault: no vault key, no export, no items whole. A Fill goes only to the site the
  popup listed the login for: a tab that moved to another site since gets nothing. On Android, a site's login is
  offered in a browser only when the browser is signed by the certificate pinned for its name (an app installed under
  a browser's name is an app); this version pins four (Chrome, Firefox, Samsung Internet, HeyTap's browser: read from
  the phones' installed copies), so in any other browser Android offers no site's login, only an app's in that app. Android 8, which does not say a page's scheme, never gets an https login offered
  (not yet tried on a real device).

## It does not protect against

- Swap on a system that writes it to disk unencrypted: vault keeps the open vault's arena, temporary unsealed JSON,
  serialization buffers, password normalization buffers, and ML-KEM decapsulation keys in page-locked memory (`mlock`,
  `MADV_DONTDUMP`, `MADV_WIPEONFORK`) as far as the system allows (`RLIMIT_MEMLOCK`, often 8 MiB; past that it stays
  marked `MADV_DONTDUMP` and `MADV_WIPEONFORK` and is wiped before unmapping). Argon2id's 256 MiB workspace is allocated
  with `mmap` + `MADV_DONTDUMP` + `MADV_WIPEONFORK` and wiped before `munmap`, but is not `mlock`ed because it exceeds
  typical `RLIMIT_MEMLOCK` limits. Small working buffers on the stack remain until overwritten. Encrypted swap, or none,
  closes this completely.
- A vault file someone else crafted, merged with its own password: its key settings may ask up to 4 GiB and 64 passes,
  a long wait on a small device. vault never writes beside such a file while reading it.
- Two programs saving at once on a file system without locks (some network and FUSE mounts): each writes its own
  temporary file and merges what it finds, but a save landing between another's read and write can be lost there.
- Malicious software on the device while the vault is open: whatever runs with your rights (a root/kernel keylogger,
  privileged touch/accessibility spyware, a hostile browser extension, a compromised system) sees what you see and type.
  Vault's built-in secure keyboard eliminates third-party soft-keyboard (IME) threats and pure OS keystroke hooks (when
  clicked with a mouse in `vault-gui`), but cannot defeat a compromised OS or privileged screen/touch capture.
- A weak or reused master password: the file can be attacked offline. Argon2id slows guessing; it cannot stop it. The
  minimum above blocks short passwords, straight runs, and the top 10,000 leaked passwords (plus simple digit/symbol
  suffix variants), but a longer phrase from a book or a password reused from another site can still pass it. Use the
  built-in EFF 8-word generator or pair the password with a 256-bit keyfile.
- A forgotten master password with no recovery code made: nothing can open the vault without it.
- A recovery code someone else finds or photographs: it opens the vault as the master password does. Keep it on paper,
  apart from the devices. A new code stops the old one opening the vault and anything saved after, but backups and
  copies made before still open with it, as they do with an old master password.
- Printing the recovery page: the printer, or the print service you choose on the phone, receives the code. A cloud
  print service sends it off the phone; print to a printer you trust or save it as a file and print that yourself.
- Losing the only device that holds the vault: backups beside the vault are on that same device. Keep a copy elsewhere
  (a USB stick, a second device; vault says when one is due) and check now and then that it opens.
- Someone who can unlock your phone or computer, or use its fingerprint or face unlock, while vault is unlocked or set to
  open by them.
- Anyone reading the screen over your shoulder, or the clipboard during the 30 seconds a copy is there on a system that
  lets other apps read it.
- On Android 10 and up, a copy another app makes within the 30 seconds after vault copied a secret, while vault is in
  the background: Android lets a background app read nothing of the clipboard, so vault cannot tell whose the clip is
  and clears it rather than leave the secret there. If vault's process is gone by then, an alarm clears it, which
  Android may deliver some minutes late (Android 8 and up; on Android 7 the clear dies with the process).
- Memory read after a lock by someone with root or a debugger on the phone or in the browser: the C core wipes the
  open vault, its keys and the master password at lock (a search of the process's memory after a lock finds no copy,
  in the program and in the extension's WebAssembly), but the apps' own layers hold the master password, the kept key
  and each password shown, copied or filled a moment as Java strings, NSStrings and JavaScript strings, which those
  languages cannot wipe. The Android app has them collected at lock (a search of its memory after a lock finds none);
  in Firefox they stay in the browser's memory, and the password filled stays in the page's field, until reused (the
  extension cannot make Firefox collect them); the iPhone app is not checked. Closing this would need every text field and the platforms' key
  stores to hand out bytes instead of strings.
- An old, unpatched phone: the Android app runs from Android 7.0 (API 24) and the iPhone app from iOS 16, and says
  nothing on a system that does not get security fixes any more.
- A weak file password on a Bitwarden export, or an export file left on a disk or a phone's Downloads: its key
  settings are Bitwarden's (as low as PBKDF2 at 5,000 iterations on an old one), so it can be guessed offline. Delete it
  once imported.
- A page you were sent to that sits at an address your login was saved for: vault matches addresses, not intentions.
- A copy of vault changed by someone else before it reached you, if you skip the check: each release's SHA256SUMS is
  signed twice, with vault's checksum key (Ed25519) and its post-quantum checksum key (ssh-mldsa44-ed25519: ML-DSA-44
  and Ed25519 together, so a forger must break both), each kept on one computer, off any server, behind a passphrase;
  the APK with vault's Android release key (RSA 4096, the same); the public halves are in the repository
  (release-key/public.txt) and README.txt says how to check a download. A key taken from the download itself proves
  nothing. Whoever holds the keys and their passphrases can sign a bad release: the keys' owner only.
- Someone with a large quantum computer (none is known to exist): they could forge the Ed25519 signature and the APK's
  RSA signature, not the post-quantum one. So the checksums hold for a reader who checks SHA256SUMS.pq.sig (OpenSSH
  10.6 or later); a reader whose OpenSSH is older checks only the Ed25519 signature and has no such protection. The
  Android app has none either: Android checks only its RSA signature (apksigner 37.0.0 can add an ML-DSA signature,
  APK Signature Scheme v3.2, but only Android 17, API 37, reads it), so a forged APK could install as an update.
- Updates: vault never updates itself and fetches nothing. On Android, Android itself refuses to install a new APK over
  vault unless it is signed with the same key, so an update signed by anyone else is refused; vault adds no check of its
  own. A first install has no earlier key to compare: check it as README.txt says. Test builds signed with the local
  debug key must be uninstalled (which deletes the vault on the phone) before a release-signed APK goes on. Firefox
  installs only the extension Mozilla signed (Mozilla's key, not ours); test/signed.sh checks it holds our sources.
- Someone who has copied the vault file off the device: no wait between guesses slows them; only the master password's
  strength and Argon2id's cost do. The waits after wrong tries protect the screen, not a stolen file.
- Someone who can change the files beside the vault (a computer's user, a phone with root or its backups on): deleting
  PATH.wait (or damaging it, or dating it back) ends a wait and starts the count again. Restarting the device and
  setting its date forward also ends a wait. So the waits guard a phone's screen, not a desktop or a file. A folder
  where PATH.wait can't be written (read-only media) gets no waits; a synced folder carries the count to the other
  devices that open the vault there.
- Coarse vault size: format 4 pads plaintext to multiples of 16 KiB inside the XChaCha20-Poly1305 seal, hiding exact
  item counts and single edits, though a very large vault (hundreds of KiB) is still distinguishable from a small one.
- Being forced to unlock it: out of scope. vault has no panic password; a wipe would remove only this device's copy.
