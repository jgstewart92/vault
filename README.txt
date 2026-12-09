vault 0.8.1: passwords in one local file, with no network

START
  ./vault-gui   the window (needs SDL3, FreeType and Fontconfig installed)
  ./vault       in any terminal or text console: runs on any 64-bit Linux with nothing installed
  The first start makes the vault and asks for its master password twice.
  A forgotten master password loses the vault unless a recovery code was made (below): write it down somewhere safe.

WHERE YOUR PASSWORDS ARE
  vault-data/passwords.vault            the vault, encrypted (key: Argon2id, 256 MiB; cipher: XChaCha20-Poly1305)
  vault-data/passwords.vault.backups/   a copy of every save: the newest 50, and the newest of each of the last 100 days
  Every save is written whole, read back, then put in place: a cut at any moment leaves the old vault or the new one.
  A damaged vault opens from its newest good backup by itself, and the damaged file is kept beside it.
  `./vault check` says whether the vault and its backups are whole, without the password.

A COPY ELSEWHERE
  The backups sit beside the vault, on the same disk: keep a copy on another disk, a USB stick or another computer too.
  ./vault save-copy /path/to/stick writes one and records it; ./vault check says how long ago the last one was and how
  many saves it is behind. ./vault check-copy FILE opens a copy with the vault's key and says how it differs (nothing is
  written to it); ./vault merge FILE brings its items in. A copy edited elsewhere is never written over: merge it
  first, then save a copy. In the window: F1, then C saves a copy and K checks one.

RECOVERY CODE
  ./vault recovery asks the master password, then makes a 256-bit post-quantum (ML-KEM-1024) recovery code of 56
  characters, shown once: write it on paper and keep it apart from the computer.
  It takes effect when you say it is written down; until then the code made before (if any) still opens the vault.
  With it, ./vault recover opens the vault when the master password is forgotten and sets a new one; the code keeps
  working after. Changing your master password with ./vault passwd rotates the vault's data key and automatically
  re-wraps it for your recovery code, so your printed recovery sheet stays valid across routine password changes.
  A new recovery code replaces the old one (backups made before still open with the old one). Whoever has the code
  opens the vault. In the window: F1, then R shows one, Enter (written down) puts it in force, and Ctrl+R on the lock
  screen takes it. Android and iPhone: Menu > Recovery code, then Written down; on the lock screen "Forgot it? Open
  with the recovery code". Format 4 vaults open in vault 0.8.0 or later (legacy format 1 and 2 vaults still open).

OPTIONAL KEYFILE
  ./vault keyfile-new /path/to/vault.key makes a 256-bit keyfile (mode 0600). Pass --keyfile FILE or set
  VAULT_KEYFILE when running init, unlock, passwd, or vault-gui, or attach/clear a keyfile directly on the lock and
  setup screens in vault-gui (Ctrl+K / Ctrl+X) and Android (Attach keyfile / Menu > Make a 256-bit keyfile).
  Keep a backup of the keyfile apart from the vault; a recovery code still opens the vault if the keyfile is lost.

PASSWORD HEALTH AUDIT (OFFLINE)
  ./vault audit [--json] checks every active login offline against the embedded top-10k leaked-password blocklist,
  weak passwords (<12 characters or straight keyboard/alphabet runs), and passwords reused across multiple logins —
  with zero network access and zero plaintext passwords printed or logged. In vault-gui: Ctrl+H (or F1, then H).
  On Android: Health button or Menu > Password health audit. In Firefox: Health button in the popup.

CHECKING THIS COPY
  ./vault selftest tests vault on this computer: a report to send, with nothing of the vault in it.
  sha256sum -c SHA256SUMS, in this folder, says each file is the one that was made.
  Built twice from clean with the same compilers, vault, vault-gui, the extension's core, the extension package and
  its source zip, and the Android app before signing come out the same, byte for byte (make check does it and compares).

HOW TO CHECK A DOWNLOAD
  A release holds vault, vault-gui, vault-android.apk, vault-firefox-VERSION.xpi, README.txt, SHA256SUMS,
  SHA256SUMS.sig and SHA256SUMS.pq.sig. Take public.txt from vault's repository (release-key/public.txt), not from
  the download: a key that came with the files proves nothing. SHA256SUMS is signed twice: by an Ed25519 key, and by
  a post-quantum key (ssh-mldsa44-ed25519: ML-DSA-44 and Ed25519 together), which needs OpenSSH 10.6 or later
  (ssh -V says which you have). In the folder with the files and public.txt:
    grep '^ssh-ed25519 ' public.txt | sed 's/^/vault namespaces="file" /' > allowed_signers
    ssh-keygen -Y verify -f allowed_signers -I vault -n file -s SHA256SUMS.sig < SHA256SUMS
    grep '^ssh-mldsa44-ed25519 ' public.txt | sed 's/^/vault namespaces="file" /' > allowed_signers_pq
    ssh-keygen -Y verify -f allowed_signers_pq -I vault -n file -s SHA256SUMS.pq.sig < SHA256SUMS
    sha256sum --ignore-missing -c SHA256SUMS
  Each ssh-keygen must say: Good "file" signature for vault. The last must say OK for each file you have. Anything
  else: do not use the files. With an OpenSSH older than 10.6 the post-quantum check cannot run (its key type is
  unknown there); the Ed25519 check alone is then the one you have. With the Android SDK's build tools, the app's
  own signature:
    apksigner verify --verbose --print-certs vault-android.apk
  must print "Number of signers: 1", and each line "... certificate SHA-256 digest:" must end in public.txt's SHA256
  (in lower case, without the colons). Updates: vault never updates itself. Android installs a new vault-android.apk over an old one
  only if both carry the same signing key, so it refuses an update signed by anyone else; vault adds no check of its
  own. A test build signed with another key must be uninstalled first, and that deletes the vault on the phone: save a
  copy elsewhere first. Firefox installs the extension only as Mozilla signed it.

ANOTHER COMPUTER
  Copy this whole folder (a USB stick, another disk). Nothing is installed and nothing goes online.
  Changed two copies? On one of them: ./vault merge /path/to/other/vault-data/passwords.vault
  (the newer edit wins and the older is kept beside it as a conflict copy; deleted items stay deleted).

FROM BITWARDEN
  In Bitwarden, export with a file password: everything, encrypted on the way.
    Browser extension (Firefox): Settings > Vault options > Export vault; Export from "My vault"; File format
      ".json (Encrypted)"; Export type "Password protected"; type a file password twice; Export vault; then
      Bitwarden's master password; Export vault.
    Phone app: Settings > Vault > Export vault; File format ".json (Password protected)"; type a file password
      twice; Bitwarden's master password; Export.
  Then: ./vault import bitwarden_export.json   It asks for that file password (three tries). Delete the file afterwards.
  In the window: F1, then I. On a phone: Menu > Import from Bitwarden or another manager. In Firefox's own vault: Import.
  A plain ".json" export imports too, with no file password: it is not encrypted, so delete it at once.
  ".json (Encrypted)" with Export type "Account restricted" opens only in that Bitwarden account: export again.
  Not in a Bitwarden .json export: attachments (its ".zip (with attachments)" export has them; vault keeps no files),
  Sends, Bitwarden's trash, and items an organization owns (export those from the organization).
  CSV exports from Bitwarden, Firefox, Chrome, Edge, KeePassXC, LastPass and 1Password import the same way
  (Bitwarden's CSV holds logins and notes only: its .json holds cards, identities, passkeys and SSH keys too).
  Only an exact copy of an item already in the vault (every field the same) is left out, and the import names it.

FIREFOX
  1. ./vault firefox    (once on each computer: tells Firefox where this program is)
  2. Install firefox/vault.xpi (in a download: vault-firefox-VERSION.xpi), signed by Mozilla: drag it onto a Firefox window, or Menu > Add-ons and themes >
     the gear > Install Add-on From File. Firefox shows what it may do and asks before adding it.
  The toolbar button unlocks the vault, lists the logins for the page, fills, copies, and makes passwords.
  Ctrl+Shift+L fills the login for the page; press it again for the next one. After you sign in with a new
  password, or change one, the button shows + to save it.
  Moved this folder? Run ./vault firefox again: Firefox keeps the program's full path.
  Firefox for Android: the same firefox/vault.xpi, copied to the phone. To add it: Settings > About Firefox, tap the
  Firefox logo five times (again after Firefox restarts); back in Settings, Install extension from file, then
  vault.xpi, then Add. A newer vault.xpi installs the same way over the old one and keeps its vault. Its button is in
  Firefox's menu under Extensions. There no program can run, so the extension holds
  the vault itself, in Firefox's storage on the phone: its button first offers to make a vault or open a vault file
  (passwords.vault), and later to save a copy, merge another vault file, or import. The first time a file is opened,
  Firefox may ask to access photos and media: allow it, or the file list does not open.

WHICH LOGINS A PAGE IS OFFERED
  A login's own site and the sites under it, "www." ignored: a login for example.com shows on www.example.com and
  shop.example.com, never on another site that shares a hosting name (alice.github.io's login is not offered on
  bob.github.io). A login saved on login.example.com is therefore not offered on www.example.com (Bitwarden offers it):
  add that address to the login, or search in the popup. Google, Microsoft and Apple each count as one site across
  their own domains. Per address, as in Bitwarden, a login can instead match by host and port, by the start of the
  address, the exact address, a regular expression, or never.

ASK AGAIN
  An item marked "Ask again" (Bitwarden's master password re-prompt) shows, copies, fills or changes its secrets only
  after the master password is typed again. Imported items keep the mark.

BUILT-IN SECURE KEYBOARD
  On Android and iPhone/iPad, secret fields (master password, setup, recovery code, password changes, ask-again, and
  secret item fields) open Vault's own built-in keyboard by default so no third-party keyboard app sees what you type.
  It includes a number row, Shift/Caps, all 95 printable ASCII characters, a dedicated Crockford Base32 layout for
  recovery codes, and an optional Shuffle button to randomize key positions. Tap System on the keyboard bar (or use
  Menu > Keyboard) to switch to Android/iOS/macOS's default keyboard anytime, and tap Use Vault keyboard to switch back.
  In Linux vault-gui, your physical keyboard stays the default; press Ctrl+B (or click Vault keyboard) on Lock, Edit or
  Ask prompts to open the in-window clickable keyboard.

ANDROID (7 and up)
  Install vault-android.apk from this folder (allow installs from your file manager when Android asks). The app has
  no internet permission. First start: make a vault, or open a vault file (passwords.vault from a computer or
  another phone, copied over by cable, card or stick). Menu > Bring in another vault file merges a copy, as
  ./vault merge does here; Menu > Save a copy elsewhere writes one (to a computer, a cloud drive, an SD card), and
  Menu > Check a copy you kept opens one with the vault's key and can merge it in.
  Autofill (Android 8 and up): Settings > Passwords and autofill (or System > Languages and input > Autofill service) >
  Vault. Logins then show under sign-in fields in apps and browsers; a login saved for an app reads
  androidapp://its.package and is offered to that app only.
  Fingerprint unlock (Android 9 and up, a fingerprint set up on the phone): Menu > Fingerprint unlock, then the master
  password and a touch. The vault's key is then kept on the phone, opened only by a fingerprint, and the lock screen and
  autofill ask for one. Adding a fingerprint to the phone or changing the master password turns it off.

IPHONE, IPAD, MAC
  Built and launched in Apple's iPhone simulator (iOS 26.5), not yet on a phone: a phone needs a Mac with Xcode and
  an Apple developer account (the source folder's ios/BUILD-ON-MAC.md). It opens the same vault file, unlocks with
  the master password or Face ID, and fills logins through iOS's AutoFill with Face ID.
  On a Mac, the command line builds with one cc line (BUILD-ON-MAC.md) and works with Firefox as here.

KEYS IN THE WINDOW: F1.   COMMANDS: ./vault help
Copies are cleared from the clipboard after 30 s and are marked so KDE's clipboard history skips them.
The vault locks after 15 minutes without input, at any prompt; a command left unfinished then saves nothing.
