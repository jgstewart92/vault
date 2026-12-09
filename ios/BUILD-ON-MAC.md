# Building vault for iPhone, iPad and Mac

Two ways: `sh ios/build-sim.sh` builds the app and its AutoFill extension for the iOS Simulator with Xcode's
command-line tools and no project file, then installs and launches it on an iPhone simulator; or an Xcode project, as
below, for signing, devices and the App Store. Both need a Mac with Xcode 26 or later. A device, App Groups, the shared
Keychain group and AutoFill on a device need an Apple Developer Program membership.

The Xcode project can also be generated: `xcodegen generate --spec ios/project.yml` (XcodeGen, `brew install xcodegen`)
writes ios/Vault.xcodeproj with the app, the extension and Apple's UI tests (ios/UITests). `sh ios/ui-test.sh` runs
those tests on an erased iPhone simulator: the app's screens, Face ID unlock, and AutoFill filling a login in Safari
from a page served on localhost, with a screenshot of each step in build/ui/shots.

## An Xcode project

1. Xcode > File > New > Project > iOS > App. Product Name "Vault", Interface Storyboard (deleted next), Language
   Objective-C, no tests. Bundle identifier `org.jste.vault`.
2. Delete the template's Main.storyboard, SceneDelegate, ViewController, AppDelegate and main, and "Main storyboard file
   base name" from the target's Info.
3. Add, without copying: ios/App/*.{h,m}, ios/Shared/*.{h,m}; from the top folder vault.c, vault.h, json.c, json.h,
   tools.c, tools.h, crypto.c, crypto.h, crypto_pq.c, crypto_pq.h, wordlist_eff.h, common_passwords.h, session.c, session.h, nfc.c, nfc.h, nfc_tables.h, selftest.c, selftest.h
   (selftest.c takes test/golden/ and test/match_cases.tsv in with #embed); ios/Assets.xcassets and
   ios/PrivacyInfo.xcprivacy.
4. Info.plist File = ios/App/Info.plist (Generate Info.plist File = No); Code Signing Entitlements =
   ios/App/Vault.entitlements.
5. File > New > Target > iOS > AutoFill Credential Provider Extension, name "AutoFill", bundle identifier
   `org.jste.vault.autofill`, embedded in Vault. Delete its template sources and storyboard; add ios/AutoFill/*.{h,m},
   ios/Shared/*.{h,m} and the same C files; Info.plist File = ios/AutoFill/Info.plist; Code Signing Entitlements =
   ios/AutoFill/AutoFill.entitlements; ios/PrivacyInfo.xcprivacy too.
6. Both targets, Build Settings: C Language Dialect c2x or newer (the core is C23); Other C Flags
   `-D_DARWIN_C_SOURCE -ffp-contract=off -Wall -Wextra`; Objective-C ARC Yes; iOS Deployment Target 16.0.
7. Signing & Capabilities, both targets: App Groups `group.org.jste.vault`; Keychain Sharing with the group
   `org.jste.vault.shared`; AutoFill Credential Provider; Data Protection Complete. Nothing asks for the network: the
   code has none.
8. Link: UIKit, AuthenticationServices, LocalAuthentication, Security, UniformTypeIdentifiers, CoreGraphics,
   QuartzCore (automatic with modules on, Xcode's default).

## Checks in the Simulator

Face ID in the Simulator: Features > Face ID > Enrolled, then Matching Face.

- First start: dark, "No vault on this device yet". Make a new vault: the master password twice; the list says
  "Nothing here yet". Menu > New login with a name, a user, a password and an address: Save shows it. Tap a row: copied;
  pasted again after 30 s, it is gone.
- Lock, then unlock with the master password (the key derivation takes a moment). Secret fields open Vault's built-in
  secure keyboard by default (QWERTY + number row, Symbols, Shuffle, and Crockford Base32 for recovery codes); tap
  System on its header bar (or Menu > Keyboard) to switch to the system default keyboard, and Use Vault keyboard to
  switch back.
- Menu > Face ID unlock: on (the master password is asked once). Lock and reopen: Face ID unlocks. Menu > Change the
  master password turns Face ID unlock off and says so.
- Files: a vault file made by the desktop program, dragged into the Simulator's Files: Menu > Bring in another vault
  file merges it. Menu > Save a copy of the vault file writes one the desktop program opens. Menu > Import takes a
  Bitwarden JSON or CSV export.
- An item set to ask for the master password again hides its secrets until "Show its secrets".
- The app switcher's picture shows only "Vault".
- Settings > General > AutoFill & Passwords > Vault (its configuration screen shows). In Safari, a sign-in page: the
  keyboard's key button > Vault: Face ID, the site's logins; one fills. A login that asks again asks Face ID once more.

## The Mac's command line and Firefox

The command `vault` and Firefox's helper (cli.c, in the top folder) build on a Mac as on Linux, without -static:

    cc -std=c2x -D_DARWIN_C_SOURCE -O2 -ffp-contract=off -Wall -Wextra -pthread cli.c vault.c json.c tools.c crypto.c crypto_pq.c session.c nfc.c selftest.c -o vault

Without a vault-data folder beside it, its vault is Library/Application Support/vault/passwords.vault in the home
directory. `./vault firefox` writes Firefox's helper file to Library/Application Support/Mozilla/NativeMessagingHosts/
there. Saves flush with F_FULLFSYNC: Apple's fsync leaves data in the drive's cache. The desktop window is not ported;
on an Apple-silicon Mac the iPad app runs instead.

## Publishing

Info.plist says ITSAppUsesNonExemptEncryption = true: the app encrypts its own data at rest (XChaCha20-Poly1305,
Argon2id) and sends nothing anywhere, and App Store Connect asks the export-compliance questions. PrivacyInfo.xcprivacy
declares no tracking and no collection; the one listed API is the file timestamps of the app's own backups (C617.1).

## Every Apple API used

| API | Where | Documentation |
| --- | --- | --- |
| UIApplicationMain, UIApplicationDelegate, UISceneConfiguration, UIWindowSceneDelegate (sceneWillResignActive:, sceneDidBecomeActive:) | main.m, AppDelegate.m, SceneDelegate.m | https://developer.apple.com/documentation/uikit/uiscenedelegate |
| UINavigationController, UINavigationBarAppearance, UIBarButtonItem initWithTitle:menu:, UIMenu, UIAction | SceneDelegate.m, ListController.m | https://developer.apple.com/documentation/uikit/uimenu |
| UITableViewController (UITableViewStyleInsetGrouped), UITableViewCell, accessoryView | ListController.m, ItemController.m | https://developer.apple.com/documentation/uikit/uitableviewcontroller |
| UISearchController, UISearchResultsUpdating, UISearchBar | ListController.m, CredentialProviderViewController.m | https://developer.apple.com/documentation/uikit/uisearchcontroller |
| UIStackView, UIScrollView (contentLayoutGuide, frameLayoutGuide), keyboardLayoutGuide | Ui.m | https://developer.apple.com/documentation/uikit/uiview/keyboardlayoutguide |
| UITextField, UITextView, UISwitch, UIButton with UIAction | Ui.m, EditController.m, GeneratorController.m | https://developer.apple.com/documentation/uikit/uitextfield |
| UIInputView, UITextField inputView / inputAccessoryView / reloadInputViews, SecRandomCopyBytes | SecureKeyboard.m | https://developer.apple.com/documentation/uikit/uiinputview |
| UIAlertController with text fields | Ui.m, ListController.m | https://developer.apple.com/documentation/uikit/uialertcontroller |
| UIPasteboard setItems:options: (UIPasteboardOptionLocalOnly, UIPasteboardOptionExpirationDate) | Ui.m | https://developer.apple.com/documentation/uikit/uipasteboard/setitems(_:options:) |
| UIDocumentPickerViewController initForOpeningContentTypes:asCopy:, initForExportingURLs:asCopy: | LockController.m, ListController.m | https://developer.apple.com/documentation/uikit/uidocumentpickerviewcontroller |
| NSFileManager containerURLForSecurityApplicationGroupIdentifier: | Core.m | https://developer.apple.com/documentation/foundation/filemanager/containerurl(forsecurityapplicationgroupidentifier:) |
| NSJSONSerialization, dispatch queues | Core.m | https://developer.apple.com/documentation/foundation/jsonserialization |
| SecItemAdd, SecItemCopyMatching, SecItemDelete, SecAccessControlCreateWithFlags (kSecAccessControlBiometryCurrentSet) | Keychain.m | https://developer.apple.com/documentation/security/secaccesscontrolcreatewithflags(_:_:_:_:) |
| LAContext (interactionNotAllowed, localizedReason) | Keychain.m | https://developer.apple.com/documentation/localauthentication/lacontext |
| ASCredentialProviderViewController, ASCredentialServiceIdentifier, ASPasswordCredential, the extension context's complete and cancel calls | CredentialProviderViewController.m | https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller |
| Info.plist keys (NSExtension, NSFaceIDUsageDescription, ITSAppUsesNonExemptEncryption), entitlements, privacy manifest | ios/*/Info.plist, ios/*/*.entitlements, ios/PrivacyInfo.xcprivacy | https://developer.apple.com/documentation/bundleresources |

## Limits

- AutoFill unlocks only with the key kept in the Keychain behind Face ID or Touch ID: an extension has too little memory
  for the 256 MiB key derivation. The app unlocks with the master password as well.
- No QuickType suggestions: nothing is put in the system's credential identity store, which would hold usernames and
  sites outside the vault file.
- Logins are added in the app; saving a sign-in from another app is not handled.
- iOS has no screenshot block for apps; the app switcher's picture is covered instead.
