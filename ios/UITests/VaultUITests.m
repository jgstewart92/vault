// The app driven as a person drives it: XCUITest taps and types in the iOS Simulator and keeps a screenshot of each
// step. XCTest runs the tests in name order on one erased simulator: test0Settings makes Vault the AutoFill provider
// (as a Vault user would: Apple's Passwords and its strong-password suggestions off), test1Screens starts from a fresh
// install, test2FaceID, test3AutoFill and test4Files go on with its vault. Face ID is the simulator's: enrolled and
// matched through its BiometricKit notifications. The sign-in page of test3 is ios/UITests/web/login.html, served on
// localhost:8765 by ios/ui-test.sh. test4Files goes through Files' picker to On My iPhone, where ios/ui-test.sh put
// ios/UITests/files (a made-up Bitwarden export, a second vault file) and afterwards checks what test4 saved there.
// test5BringIn runs alone after the app is removed: a fresh install brings in the copy test4 saved. test6Selftest runs
// the self-test from the menu: every test passes on this simulator, Copy report copies.
#import <XCTest/XCTest.h>
#include <notify.h>

static NSString *const MASTER = @"correct horse battery staple";
static NSString *const NEW_MASTER = @"another horse, another staple";
static NSString *const OTHER_MASTER = @"other vault password";   // ios/UITests/files/other.vault's
static NSString *const RECOVERED = @"set by the recovery code";   // test7's new master password
static NSString *const PAGE = @"http://localhost:8765/login.html";

@interface VaultUITests : XCTestCase
@end

@implementation VaultUITests {
    XCUIApplication *app;
    NSString *part;
    int shots;
}

- (void)setUp
{
    self.continueAfterFailure = NO;
    app = [XCUIApplication new];
    // Existing tests drive XCUITest's typeText: (system keyboard); test8SecureKeyboard launches with default settings
    // (Vault's built-in secure keyboard ON) and taps the in-app keys directly.
    app.launchArguments = @[@"-vaultSecureKeyboard", @"NO"];
    [app launch];
}

- (void)test6Selftest
{
    part = @"6";
    [self openVault];   /* the list (Face ID from test2 opens the lock screen again at once) */
    [self menu:@"Self-test (a report to send)"];
    XCUIElement *head = app.staticTexts[@"selftest-head"];
    XCTAssertTrue([head waitForExistenceWithTimeout:10], @"no self-test screen");
    NSPredicate *done = [NSPredicate predicateWithFormat:@"label CONTAINS 'passed'"];
    [self waitForExpectations:@[[self expectationForPredicate:done evaluatedWithObject:head handler:nil]] timeout:120];
    [self shot:@"self-test"];
    [self tree:app name:@"self-test"];
    XCTAssertTrue([head.label hasSuffix:@" 0 failed"], @"the self-test: %@ / %@", head.label, app.textViews[@"selftest-report"].value);
    [self tap:@"Copy report"];
    XCTAssertTrue([app.staticTexts[@"The report is copied: nothing of the vault is in it."] waitForExistenceWithTimeout:5], @"not copied");
    [self back];
}

// ---- helpers ----

- (void)shot:(NSString *)name
{
    XCTAttachment *a = [XCTAttachment attachmentWithScreenshot:XCUIScreen.mainScreen.screenshot];
    a.name = [NSString stringWithFormat:@"%@-%02d %@", part, ++shots, name];
    a.lifetime = XCTAttachmentLifetimeKeepAlways;
    [self addAttachment:a];
}

/** What an app shows, as text: kept beside the screenshots when a step cannot find what it looks for. */
- (void)tree:(XCUIApplication *)of name:(NSString *)name
{
    XCTAttachment *a = [XCTAttachment attachmentWithString:of.debugDescription];
    a.name = [NSString stringWithFormat:@"%@-%02d %@ (elements)", part, ++shots, name];
    a.lifetime = XCTAttachmentLifetimeKeepAlways;
    [self addAttachment:a];
}

- (XCUIElement *)text:(NSString *)piece in:(XCUIApplication *)of
{
    return [[of.staticTexts matchingPredicate:[NSPredicate predicateWithFormat:@"label CONTAINS %@", piece]] firstMatch];
}

- (void)see:(NSString *)piece
{
    XCTAssertTrue([[self text:piece in:app] waitForExistenceWithTimeout:30], @"not on the screen: %@", piece);
}

- (void)notSee:(NSString *)piece
{
    XCTAssertFalse([self text:piece in:app].exists, @"on the screen, and should not be: %@", piece);
}

- (void)tap:(NSString *)label
{
    XCUIElement *b = app.buttons[label].firstMatch;
    XCTAssertTrue([b waitForExistenceWithTimeout:10], @"no button %@", label);
    [b tap];
}

- (void)tapText:(NSString *)label
{
    XCUIElement *t = app.staticTexts[label].firstMatch;
    XCTAssertTrue([t waitForExistenceWithTimeout:10], @"no %@ to tap", label);
    [t tap];
}

- (XCUIElement *)field:(NSString *)placeholder in:(XCUIElement *)scope
{
    NSPredicate *p = [NSPredicate predicateWithFormat:@"placeholderValue == %@ AND (elementType == %lu OR elementType == %lu)", placeholder,
                      (unsigned long)XCUIElementTypeTextField, (unsigned long)XCUIElementTypeSecureTextField];
    return [[scope descendantsMatchingType:XCUIElementTypeAny] matchingPredicate:p].firstMatch;
}

- (void)type:(NSString *)value into:(NSString *)placeholder
{
    XCUIElement *f = [self field:placeholder in:app];
    XCTAssertTrue([f waitForExistenceWithTimeout:10], @"no field %@", placeholder);
    [f tap];
    [f typeText:value];
    NSString *now = [f.value isKindOfClass:[NSString class]] ? f.value : @"";   // a secure field reads as one dot a character
    XCTAssertEqual(now.length, value.length, @"field %@ holds %lu characters of the %lu typed", placeholder,
                   (unsigned long)now.length, (unsigned long)value.length);
}

- (void)menu:(NSString *)item
{
    [app.navigationBars.buttons[@"Menu"] tap];
    XCUIElement *b = app.buttons[item].firstMatch, *list = app.collectionViews.firstMatch;
    for (int i = 0; i < 4 && ![b waitForExistenceWithTimeout:i ? 2 : 5]; i++) [list swipeUp];   // rows below the fold load as they show
    XCTAssertTrue(b.exists, @"no menu item %@", item);
    [b tap];
}

- (void)back
{
    [[app.navigationBars.buttons elementBoundByIndex:0] tap];
}

- (void)alert:(NSString *)title type:(NSArray<NSString *> *)values press:(NSString *)button
{
    XCUIElement *a = app.alerts[title];
    XCTAssertTrue([a waitForExistenceWithTimeout:30], @"no alert %@", title);
    for (NSUInteger i = 0; i < values.count; i++) {
        XCUIElement *f = [a.secureTextFields elementBoundByIndex:i];
        [f tap];
        [f typeText:values[i]];
    }
    [a.buttons[button] tap];
}

- (void)onList
{
    XCTAssertTrue([app.navigationBars.buttons[@"Lock"] waitForExistenceWithTimeout:30], @"not on the vault's list");
}

- (void)unlock:(NSString *)password
{
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:30], @"not on the lock screen");
    [self type:password into:@"Master password"];
    [self tap:@"Unlock"];
    [self onList];
}

- (void)newLogin:(NSString *)name user:(NSString *)user password:(NSString *)password address:(NSString *)address again:(BOOL)again
{
    [self menu:@"New login"];
    XCTAssertTrue([app.navigationBars[@"New login"] waitForExistenceWithTimeout:10]);
    [self type:name into:@"Name"];
    [self type:user into:@"User"];
    [self type:password into:@"Password"];
    XCUIElement *addresses = [app.textViews elementBoundByIndex:0];
    [addresses tap];
    [addresses typeText:address];
    if (again) [[app.switches elementBoundByIndex:1] tap];
    [app.navigationBars.buttons[@"Save"] tap];
    [self onList];
}

static void enroll_face(BOOL on)
{
    int token = 0;
    notify_register_check("com.apple.BiometricKit.enrollmentChanged", &token);
    notify_set_state(token, on ? 1 : 0);
    notify_post("com.apple.BiometricKit.enrollmentChanged");
}

/** Allows the first use of Face ID when iOS asks, then shows a matching face until `until` appears. */
- (BOOL)face:(XCUIElement *)until
{
    XCUIApplication *springboard = [[XCUIApplication alloc] initWithBundleIdentifier:@"com.apple.springboard"];
    for (int i = 0; i < 20; i++) {
        if (until.exists) return YES;
        for (XCUIApplication *a in @[app, springboard]) {
            XCUIElement *ask = a.alerts.firstMatch;
            if (!ask.exists) continue;
            [self shot:@"iOS asks about Face ID"];
            XCUIElement *yes = ask.buttons[@"OK"].exists ? ask.buttons[@"OK"] : ask.buttons[@"Allow"];
            if (yes.exists) [yes tap];
        }
        notify_post("com.apple.BiometricKit_Sim.pearl.match");
        [NSThread sleepForTimeInterval:1];
    }
    return until.exists;
}

/** Settings > General > AutoFill & Passwords, as an element of Settings. */
- (XCUIApplication *)autofillSettings
{
    XCUIApplication *settings = [[XCUIApplication alloc] initWithBundleIdentifier:@"com.apple.Preferences"];
    [settings launch];
    XCUIElement *general = settings.staticTexts[@"General"].firstMatch;
    if ([general waitForExistenceWithTimeout:15]) [general tap];
    XCUIElement *passwords = settings.staticTexts[@"AutoFill & Passwords"].firstMatch;
    if (![passwords waitForExistenceWithTimeout:10]) [self tree:settings name:@"Settings, General"];
    XCTAssertTrue(passwords.exists, @"no AutoFill & Passwords in Settings");
    [passwords tap];
    return settings;
}

/** A switch of Settings to on or off, with any question iOS asks about it answered yes; a tap that does not take (they
    sometimes do not, mid-animation) is tried again. Says whether the switch ended where it should. */
- (BOOL)set:(XCUIElement *)toggle on:(BOOL)on in:(XCUIApplication *)settings
{
    XCTAssertTrue([toggle waitForExistenceWithTimeout:10], @"no switch %@", toggle);
    NSString *want = on ? @"1" : @"0";
    for (int tries = 0; tries < 3 && ![[toggle.value description] isEqualToString:want]; tries++) {
        XCUIElement *knob = toggle.switches.firstMatch;   // the control itself: the cell's middle is only its label
        if (knob.exists && knob.hittable) [knob tap]; else [[toggle coordinateWithNormalizedOffset:CGVectorMake(0.93, 0.5)] tap];
        XCUIElement *ask = settings.alerts.firstMatch;
        if ([ask waitForExistenceWithTimeout:2]) {
            [self shot:@"Settings asks"];
            NSPredicate *notNo = [NSPredicate predicateWithFormat:@"NOT (label IN %@)", @[@"Cancel", @"Don’t Allow", @"Don't Allow"]];
            [[ask.buttons matchingPredicate:notNo].firstMatch tap];
        }
        XCUIElement *done = settings.buttons[@"Done"].firstMatch;   // a provider's own AutoFill screen, Vault's
        if ([done waitForExistenceWithTimeout:on ? 8 : 1]) {
            [self shot:@"the provider's AutoFill screen"];
            [done tap];
        }
        NSPredicate *there = [NSPredicate predicateWithFormat:@"value == %@", want];
        [XCTWaiter waitForExpectations:@[[[XCTNSPredicateExpectation alloc] initWithPredicate:there object:toggle]] timeout:3];   // no failure: tried again
    }
    return [[toggle.value description] isEqualToString:want];
}

/** Opens the lock screen as the earlier tests left it: by Face ID when the vault's key is kept, else with the master
    password test1 left (the new one, or the first if test1 stopped before changing it). */
- (void)openVault
{
    enroll_face(YES);
    XCUIElement *list = app.navigationBars.buttons[@"Lock"];
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:30] || list.exists, @"not on the lock screen");
    if ([self face:list]) return;
    for (NSString *master in @[NEW_MASTER, MASTER]) {
        [self type:master into:@"Master password"];
        [self tap:@"Unlock"];
        if ([list waitForExistenceWithTimeout:20]) return;
    }
    XCTFail(@"the vault did not open");
}

/** Files' picker, shown over the app: Browse, On My iPhone, then the file whose name starts with `file` (opening), or
    with no file the place confirmed (saving). */
- (void)files:(NSString *)file
{
    XCUIElement *place = app.staticTexts[@"On My iPhone"].firstMatch, *browse = app.buttons[@"Browse"].firstMatch;
    if (![place waitForExistenceWithTimeout:5] && [browse waitForExistenceWithTimeout:10]) {
        [browse tap];
        if (![place waitForExistenceWithTimeout:5]) [browse tap];   // again: to Browse's top
    }
    if (![place waitForExistenceWithTimeout:10]) { [self shot:@"Files' picker"]; [self tree:app name:@"Files' picker"]; }
    XCTAssertTrue(place.exists, @"no On My iPhone in Files' picker");
    [place tap];
    if (file) {
        NSPredicate *named = [NSPredicate predicateWithFormat:@"label BEGINSWITH %@", file];
        XCUIElement *f = [app.cells matchingPredicate:named].firstMatch;
        if (![f waitForExistenceWithTimeout:10]) f = [app.staticTexts matchingPredicate:named].firstMatch;
        [self shot:[@"Files, On My iPhone, for " stringByAppendingString:file]];
        if (!f.exists) [self tree:app name:@"Files, On My iPhone"];
        XCTAssertTrue(f.exists, @"no %@ in On My iPhone", file);
        [f tap];
        return;
    }
    XCUIElement *save = nil;
    for (int i = 0; i < 10 && !save; i++) {
        for (NSString *label in @[@"Save", @"Move", @"Copy", @"Done", @"Export"]) {
            XCUIElement *b = app.buttons[label].firstMatch;
            if (b.exists && b.hittable) { save = b; break; }
        }
        if (!save) [NSThread sleepForTimeInterval:1];
    }
    [self shot:@"Files, saving in On My iPhone"];
    if (!save) [self tree:app name:@"Files, saving"];
    XCTAssertNotNil(save, @"no button to save in Files' picker");
    [save tap];
}

// ---- the tests ----

- (void)test0Settings
{
    part = @"0";
    XCUIApplication *settings = [self autofillSettings];
    XCUIElement *vault = [[settings.switches matchingPredicate:[NSPredicate predicateWithFormat:@"label BEGINSWITH 'Vault'"]] firstMatch];
    if (![vault waitForExistenceWithTimeout:10]) [self tree:settings name:@"AutoFill & Passwords"];
    BOOL on = [self set:vault on:YES in:settings];
    [self set:settings.switches[@"AutoFillFromPasswordsToggle"].firstMatch on:NO in:settings];
    [self set:settings.switches[@"SuggestStrongPasswordsToggle"].firstMatch on:NO in:settings];
    [self shot:@"AutoFill from Vault"];
    XCTAssertTrue(on && [[vault.value description] isEqualToString:@"1"], @"Vault is not on as the AutoFill provider");
}

- (void)test1Screens
{
    part = @"1";
    [self see:@"No vault on this device yet."];
    [self shot:@"start"];
    [self tap:@"Make a new vault"];
    XCTAssertTrue([app.navigationBars[@"A new vault"] waitForExistenceWithTimeout:10]);
    [self type:MASTER into:@"Master password"];
    [self type:MASTER into:@"Again"];
    [self shot:@"a new vault"];
    [self tap:@"Make"];
    // setup's last step: a copy elsewhere offered (test4 saves one); not now here
    XCTAssertTrue([app.alerts[@"One more step: a copy elsewhere"] waitForExistenceWithTimeout:30], @"no copy offered at setup");
    [self shot:@"a copy offered at setup"];
    [app.alerts[@"One more step: a copy elsewhere"].buttons[@"Not now"] tap];
    // the note stands where the count does (ListController's reload), so no "Nothing here yet" under it; on the
    // iPhone it stays there until a search (the search below shows "3 items")
    [self see:@"Not now: the menu's Save a copy elsewhere makes one later."];
    [self shot:@"empty"];

    [self newLogin:@"Example" user:@"alice@example.com" password:@"pw-Example-1" address:@"https://example.com" again:NO];
    [self newLogin:@"Local" user:@"alice-local" password:@"pw-Local-3" address:@"http://localhost:8765" again:NO];
    [self newLogin:@"Bank" user:@"bob" password:@"pw-Bank-2" address:@"https://bank.example" again:YES];
    for (NSString *name in @[@"Example", @"Local", @"Bank"]) XCTAssertTrue([app.staticTexts[name].firstMatch waitForExistenceWithTimeout:10], @"no row %@", name);
    [self shot:@"three logins"];

    // one login: hidden until shown, a copy, a new password with the old one kept, the trash and back
    [self tapText:@"Example"];
    XCTAssertTrue([app.navigationBars[@"Example"] waitForExistenceWithTimeout:10]);
    [self notSee:@"pw-Example-1"];
    [app.buttons[@"Show"].firstMatch tap];
    [self see:@"pw-Example-1"];
    [self tapText:@"alice@example.com"];
    [self see:@"User copied"];
    [self shot:@"a login"];
    [self tapText:@"Edit"];
    XCTAssertTrue([app.navigationBars[@"Edit"] waitForExistenceWithTimeout:10]);
    [self tap:@"New password"];
    [self see:@"A new password is in the field"];
    [self shot:@"editing"];
    [app.navigationBars.buttons[@"Save"] tap];
    [self see:@"Older (1)"];
    [self tapText:@"To trash"];
    [self see:@"Moved to the trash."];
    [self tapText:@"Restore"];
    [self see:@"Restored."];
    [self shot:@"history, trash, restore"];
    [self back];
    [self onList];

    // search
    XCUIElement *search = app.searchFields[@"Search"];
    XCTAssertTrue([search waitForExistenceWithTimeout:10]);
    [search tap];
    [search typeText:@"bank"];
    [self see:@"1 item"];
    [self shot:@"search"];
    [[app.buttons matchingPredicate:[NSPredicate predicateWithFormat:@"label IN %@", @[@"close", @"Cancel"]]].firstMatch tap];
    [self see:@"3 items"];

    // a login that asks for the master password again
    [self tapText:@"Bank"];
    [self see:@"Asks for the master password"];
    [self notSee:@"pw-Bank-2"];
    [self shot:@"asks again, closed"];
    [self tapText:@"Show its secrets"];
    [self alert:@"Master password" type:@[MASTER] press:@"OK"];
    XCUIElement *show = app.buttons[@"Show"].firstMatch;
    XCTAssertTrue([show waitForExistenceWithTimeout:20]);
    [show tap];
    [self see:@"pw-Bank-2"];
    [self shot:@"asks again, opened"];
    [self back];
    [self onList];

    // the generator and the file's check
    [self menu:@"Password generator"];
    [self see:@"bits of randomness"];
    [self tap:@"New"];
    [self shot:@"generator"];
    [self back];
    [self menu:@"Check the vault file"];
    XCTAssertTrue([app.alerts[@"The vault file"] waitForExistenceWithTimeout:30]);
    [self shot:@"check"];
    [app.alerts[@"The vault file"].buttons[@"OK"] tap];

    // lock: a wrong master password is refused, the right one opens
    [app.navigationBars.buttons[@"Lock"] tap];
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:10]);
    [self type:@"not the password" into:@"Master password"];
    [self tap:@"Unlock"];
    [self see:@"Wrong master password"];
    [self shot:@"wrong password"];
    [self unlock:MASTER];

    // a new master password: the old one stops opening the vault
    [self menu:@"Change the master password"];
    [self alert:@"Change the master password" type:@[MASTER, NEW_MASTER, NEW_MASTER] press:@"Change"];
    XCTAssertTrue([app.alerts[@"Changed"] waitForExistenceWithTimeout:30]);
    [app.alerts[@"Changed"].buttons[@"OK"] tap];
    [app.navigationBars.buttons[@"Lock"] tap];
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:10]);
    [self type:MASTER into:@"Master password"];
    [self tap:@"Unlock"];
    [self see:@"Wrong master password"];
    [self unlock:NEW_MASTER];
    [self see:@"3 items"];
    [self shot:@"the new master password opens it"];
}

- (void)test2FaceID
{
    part = @"2";
    enroll_face(YES);
    // the master password test1 left: the new one, or the first if test1 stopped before changing it
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:30], @"not on the lock screen");
    NSString *master = NEW_MASTER;
    [self type:master into:@"Master password"];
    [self tap:@"Unlock"];
    if (![app.navigationBars.buttons[@"Lock"] waitForExistenceWithTimeout:20]) {
        master = MASTER;
        [self type:master into:@"Master password"];
        [self tap:@"Unlock"];
    }
    [self onList];
    [self menu:@"Face ID unlock: off (tap to turn on)"];
    [self alert:@"Master password, to turn on Face ID unlock" type:@[master] press:@"OK"];
    XCUIElement *on = app.alerts[@"Face ID unlock is on"], *off = app.alerts[@"Face ID unlock is not on"];
    for (int i = 0; i < 30 && !on.exists && !off.exists; i++) [NSThread sleepForTimeInterval:1];
    [self shot:@"turning Face ID unlock on"];
    if (!on.exists) [self tree:app name:@"Face ID unlock refused"];
    XCTAssertTrue(on.exists, @"Face ID unlock did not turn on");
    [on.buttons[@"OK"] tap];

    // locked, the lock screen asks Face ID by itself
    [app.navigationBars.buttons[@"Lock"] tap];
    BOOL opened = [self face:app.navigationBars.buttons[@"Lock"]];
    [self shot:opened ? @"opened by Face ID" : @"Face ID did not open it"];
    if (!opened) [self tree:app name:@"after Face ID"];
    XCTAssertTrue(opened, @"Face ID did not unlock the vault");
}

/** After test2 (Face ID on): the practice unlock. The last practice moved 15 days back (a launch argument: NSUserDefaults'
    argument domain, read before the app's own), the lock screen asks the master password and does not try Face ID; a
    practice one day back, Face ID opens it as before. */
- (void)test2Practice
{
    part = @"2p";
    enroll_face(YES);
    [app terminate];
    NSDateFormatter *iso = [NSDateFormatter new];
    iso.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    iso.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    iso.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
    NSString *(^back)(double) = ^(double days) {
        return [NSString stringWithFormat:@"<date>%@</date>", [iso stringFromDate:[NSDate dateWithTimeIntervalSinceNow:-days * 86400]]];
    };
    app.launchArguments = @[@"-practiced", back(15), @"-vaultSecureKeyboard", @"NO"];
    [app launch];
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:30], @"not on the lock screen");
    [self see:@"Practice: unlock with the master password this time."];
    [NSThread sleepForTimeInterval:3];
    XCTAssertFalse(app.navigationBars.buttons[@"Lock"].exists, @"Face ID opened the vault although a practice was due");
    [self shot:@"a practice due: the master password asked"];
    [self unlock:NEW_MASTER];
    [self onList];
    [app terminate];
    app.launchArguments = @[@"-practiced", back(1), @"-vaultSecureKeyboard", @"NO"];
    [app launch];
    BOOL opened = [self face:app.navigationBars.buttons[@"Lock"]];
    [self shot:opened ? @"practiced a day ago: Face ID" : @"practiced a day ago: Face ID did not open it"];
    XCTAssertTrue(opened, @"Face ID did not open the vault when no practice was due");
    app.launchArguments = @[@"-vaultSecureKeyboard", @"NO"];
}

- (void)test3AutoFill
{
    part = @"3";
    enroll_face(YES);

    // Safari: the sign-in page, the keyboard's passwords, Vault behind Face ID, the login filled
    if (@available(iOS 16.4, *)) [XCUIDevice.sharedDevice.system openURL:[NSURL URLWithString:PAGE]];
    XCUIApplication *safari = [[XCUIApplication alloc] initWithBundleIdentifier:@"com.apple.mobilesafari"];
    XCUIElement *user = [self field:@"User" in:safari];
    if (![user waitForExistenceWithTimeout:30]) {
        for (NSString *b in @[@"Continue", @"Not Now", @"Close"]) if (safari.buttons[b].exists) [safari.buttons[b] tap];
    }
    if (![user waitForExistenceWithTimeout:20]) [self tree:safari name:@"Safari"];
    XCTAssertTrue(user.exists, @"the sign-in page did not load");
    [user tap];
    if (![safari.keyboards.firstMatch waitForExistenceWithTimeout:10]) [user tap];
    [safari.keyboards.firstMatch waitForExistenceWithTimeout:10];
    [NSThread sleepForTimeInterval:1];
    [self shot:@"the sign-in page, user field"];
    [self tree:safari name:@"Safari, user field"];
    XCUIElement *key = nil;
    for (NSString *label in @[@"Passwords", @"AutoFill Passwords", @"Vault", @"Password Options"]) {
        XCUIElement *b = safari.buttons[label].firstMatch;
        if (b.exists) { key = b; break; }
    }
    XCTAssertNotNil(key, @"no passwords key above the keyboard");
    [key tap];
    [NSThread sleepForTimeInterval:2];
    [self shot:@"after the passwords key"];
    XCUIElement *chooseVault = safari.buttons[@"Vault"].firstMatch;
    if (chooseVault.exists) { [chooseVault tap]; [NSThread sleepForTimeInterval:2]; }
    XCUIElement *row = safari.staticTexts[@"Local"].firstMatch;
    BOOL listed = [self face:row];
    [self shot:listed ? @"Vault's list for this page" : @"Vault's list did not show"];
    if (!listed) [self tree:safari name:@"after Face ID in AutoFill"];
    XCTAssertTrue(listed, @"Vault's list for the page did not show");
    [row tap];
    NSPredicate *filled = [NSPredicate predicateWithFormat:@"value == 'alice-local'"];
    [self expectationForPredicate:filled evaluatedWithObject:user handler:nil];
    [self waitForExpectationsWithTimeout:20 handler:nil];
    [self shot:@"filled from Vault"];
}

- (void)test4Files
{
    part = @"4";
    [self openVault];
    [self shot:@"open"];

    // a Bitwarden export (two logins) and another vault file (one login), each picked in Files; the list's note
    // stands where its count does
    [self menu:@"Import from Bitwarden or another manager"];
    [self files:@"bitwarden-export"];
    [self see:@"Imported 2 new"];
    [self see:@"Imported One"];
    [self see:@"Imported Two"];
    [self shot:@"imported"];
    // a Bitwarden export protected by a file password (one a Bitwarden client made: test/bitwarden/SOURCE.txt): the
    // file password asked for, again after a wrong one, then its two logins in. That file is GPL-3.0 test data, left out
    // of the published tree: ios/ui-test.sh then sets VAULT_SKIP_PROTECTED for this test and the step is skipped.
    if (NSProcessInfo.processInfo.environment[@"VAULT_SKIP_PROTECTED"]) {
        NSLog(@"SKIP a password-protected Bitwarden export: ios/UITests/files/bitwarden-protected.json is not here");
    } else {
        [self menu:@"Import from Bitwarden or another manager"];
        [self files:@"bitwarden-protected"];
        [self alert:@"File password of the export" type:@[@"not it"] press:@"Import"];
        [self alert:@"File password of the export" type:@[@"pass"] press:@"Import"];
        [self see:@"from the password-protected Bitwarden export"];
        [self see:@"second cipher"];
        [self shot:@"imported, password-protected"];
    }
    [self menu:@"Bring in another vault file (merge)"];
    [self files:@"other"];
    [self alert:@"Master password of that vault file" type:@[OTHER_MASTER] press:@"OK"];
    [self see:@"Merged: 1 new, 0 newer."];
    [self see:@"Merged site"];
    [self shot:@"merged"];

    // a copy of the vault file and a plain export, each saved in On My iPhone (ios/ui-test.sh reads them there); the
    // copy read back and recorded, then checked with the vault's key and merged (nothing new)
    [self menu:@"Save a copy elsewhere"];
    [self files:nil];
    [self see:@"A copy is saved and read back"];
    [self shot:@"a copy saved"];
    [self menu:@"Check a copy you kept"];
    [self files:@"passwords"];
    XCTAssertTrue([app.alerts[@"The copy opens"] waitForExistenceWithTimeout:30], @"no alert The copy opens");
    [self shot:@"a copy checked"];
    [self alert:@"The copy opens" type:@[] press:@"Merge it"];
    [self see:@"Merged: 0 new, 0 newer, 0 kept both ways."];
    [self menu:@"Export, not encrypted"];
    [self alert:@"Export everything, not encrypted?" type:@[] press:@"Export"];
    [self alert:@"Export: the master password first" type:@[NEW_MASTER] press:@"OK"];
    [self files:nil];
    [self see:@"Saved where you chose."];
    [self shot:@"an export saved"];
}

/** Alone on a fresh install (ios/ui-test.sh removes the app first): the copy test4 saved becomes this device's vault. */
- (void)test5BringIn
{
    part = @"5";
    [self see:@"No vault on this device yet."];
    [self tap:@"Open a vault file"];
    [self files:@"passwords"];
    [self see:@"Vault file brought in"];
    [self shot:@"brought in"];
    [self openVault];
    [self see:@"Merged site"];
    [self see:@"Imported Two"];
    [self shot:@"the copy, open"];
}

/** After test6: Face ID unlock turned off (a forgotten master password with no other way in), a recovery code made;
    locked, the code opens the vault and sets a new master password, and the new password opens the vault. */
- (void)test7Recovery
{
    part = @"7";
    [self openVault];
    [self menu:@"Face ID unlock: on (tap to turn off)"];   // test2 turned it on
    XCUIElement *off = app.alerts[@"Face ID unlock is off"];
    XCTAssertTrue([off waitForExistenceWithTimeout:10], @"Face ID unlock did not turn off");
    [off.buttons[@"OK"] tap];
    [self menu:@"Recovery code"];
    XCUIElement *what = app.alerts[@"Recovery code"];
    XCTAssertTrue([what waitForExistenceWithTimeout:20], @"no recovery code alert");
    [self shot:@"what a recovery code is"];
    [(what.buttons[@"Make one"].exists ? what.buttons[@"Make one"] : what.buttons[@"Make a new one"]) tap];
    [self alert:@"A recovery code: the master password first" type:@[@"not the password"] press:@"OK"];
    XCTAssertTrue([app.alerts[@"No code made"] waitForExistenceWithTimeout:30], @"a wrong master password made a code");
    [app.alerts[@"No code made"].buttons[@"OK"] tap];
    [self menu:@"Recovery code"];
    XCTAssertTrue([what waitForExistenceWithTimeout:20], @"no recovery code alert");
    [(what.buttons[@"Make one"].exists ? what.buttons[@"Make one"] : what.buttons[@"Make a new one"]) tap];
    [self alert:@"A recovery code: the master password first" type:@[NEW_MASTER] press:@"OK"];
    XCUIElement *shown = app.alerts[@"Recovery code: shown this once"];
    XCTAssertTrue([shown waitForExistenceWithTimeout:60], @"no code shown");
    [self shot:@"the recovery code, shown once"];
    NSString *code = nil;
    NSRegularExpression *rx = [NSRegularExpression regularExpressionWithPattern:@"[0-9A-Z]{4}(-[0-9A-Z]{4}){7,13}" options:0 error:nil];
    for (XCUIElement *t in shown.staticTexts.allElementsBoundByIndex) {
        NSTextCheckingResult *m = [rx firstMatchInString:t.label options:0 range:NSMakeRange(0, t.label.length)];
        if (m) { code = [t.label substringWithRange:m.range]; break; }
    }
    XCTAssertNotNil(code, @"no code in the alert");
    XCTAssertTrue(shown.buttons[@"Print a page"].exists, @"no Print a page");   // the print sheet itself is the system's: not driven here
    [shown.buttons[@"Written down"] tap];
    [self see:@"The new recovery code is in force"];   // in force only now, after it was shown

    [self lockNow];
    [self tap:@"Forgot it? Open with the recovery code"];
    XCUIElement *ask = app.alerts[@"Open with the recovery code"];
    XCTAssertTrue([ask waitForExistenceWithTimeout:10], @"no recovery code field");
    XCUIElement *field = ask.secureTextFields.firstMatch.exists ? ask.secureTextFields.firstMatch : ask.textFields.firstMatch;
    [field tap];
    [field typeText:[code stringByReplacingOccurrencesOfString:@"-" withString:@" "]];   // spaces, as copied off paper
    [self shot:@"the code typed"];
    [ask.buttons[@"Open"] tap];
    [self alert:@"Opened: a new master password" type:@[RECOVERED, RECOVERED] press:@"Set it"];
    [self see:@"The new master password is set"];
    [self shot:@"a new master password, by the code"];
    [self onList];

    [self lockNow];
    [self unlock:RECOVERED];
    [self shot:@"the new master password opens it"];
}

/** After test7 (Face ID off, password = RECOVERED): launch with real default settings (Vault's built-in secure keyboard
    ON by default), exercise Shift, Symbols, Del/Clear, Shuffle, unlock strictly by tapping Vault Secure Keyboard keys,
    and verify 1-tap switching to System default and back. */
- (void)test8SecureKeyboard
{
    part = @"8";
    [app terminate];
    app.launchArguments = @[];   // real user default: Vault Secure Keyboard ON
    [app launch];
    XCTAssertTrue([app.navigationBars[@"Vault is locked"] waitForExistenceWithTimeout:30], @"not on the lock screen");
    XCUIElement *pw = [self field:@"Master password" in:app];
    XCTAssertTrue([pw waitForExistenceWithTimeout:10], @"no master password field");
    if (![app.buttons[@"vk-switch-system"] waitForExistenceWithTimeout:5]) [pw tap];
    XCTAssertTrue([app.buttons[@"vk-switch-system"] waitForExistenceWithTimeout:10], @"Vault secure keyboard did not appear by default");
    XCTAssertTrue(app.buttons[@"vk-shuffle"].exists && app.buttons[@"vk-key-a"].exists, @"Vault secure keyboard keys missing");
    [self shot:@"vault secure keyboard default"];

    // Shift once -> uppercase -> auto-releases; Symbols page -> punctuation -> back; Clear empties field
    [app.buttons[@"vk-shift"] tap];
    XCTAssertTrue([app.buttons[@"vk-key-A"] waitForExistenceWithTimeout:5], @"Shift did not show uppercase keys");
    [app.buttons[@"vk-key-A"] tap];
    XCTAssertTrue([app.buttons[@"vk-key-a"] waitForExistenceWithTimeout:5], @"Shift did not release after one character");
    [app.buttons[@"vk-mode"] tap];
    XCTAssertTrue([app.buttons[@"vk-key-!"] waitForExistenceWithTimeout:5], @"Symbols page did not open");
    [app.buttons[@"vk-key-!"] tap];
    [app.buttons[@"vk-mode"] tap];
    XCTAssertTrue([app.buttons[@"vk-key-a"] waitForExistenceWithTimeout:5], @"ABC did not return to QWERTY");
    [app.buttons[@"vk-del"] tap];
    [app.buttons[@"vk-clear"] tap];

    // Shuffle toggle on and off
    [app.buttons[@"vk-shuffle"] tap];
    [self shot:@"vault secure keyboard shuffled"];
    [app.buttons[@"vk-shuffle"] tap];

    // Type RECOVERED ("set by the recovery code") strictly through Vault Secure Keyboard taps and unlock
    for (NSUInteger i = 0; i < RECOVERED.length; i++) {
        NSString *ch = [RECOVERED substringWithRange:NSMakeRange(i, 1)];
        NSString *aid = [ch isEqualToString:@" "] ? @"vk-space" : [@"vk-key-" stringByAppendingString:ch];
        XCUIElement *k = app.buttons[aid].firstMatch;
        XCTAssertTrue([k waitForExistenceWithTimeout:5], @"no secure key %@", aid);
        [k tap];
    }
    [app.buttons[@"vk-done"] tap];
    [self onList];
    [self shot:@"unlocked by vault secure keyboard"];

    // Lock again and verify 1-tap toggle to System default and back to Vault keyboard
    [self lockNow];
    XCUIElement *pw2 = [self field:@"Master password" in:app];
    if (![app.buttons[@"vk-switch-system"] waitForExistenceWithTimeout:5]) [pw2 tap];
    XCTAssertTrue([app.buttons[@"vk-switch-system"] waitForExistenceWithTimeout:10], @"no System switch button");
    [app.buttons[@"vk-switch-system"] tap];
    XCTAssertTrue([app.buttons[@"vk-switch-vault"] waitForExistenceWithTimeout:10], @"System mode did not show Use Vault keyboard bar");
    [self shot:@"switched to system keyboard"];
    [app.buttons[@"vk-switch-vault"] tap];
    XCTAssertTrue([app.buttons[@"vk-switch-system"] waitForExistenceWithTimeout:10], @"Use Vault keyboard did not restore Vault keyboard");
}

/** The list's Lock, then the lock screen; what is on the screen kept when it does not come. */
- (void)lockNow
{
    XCUIElement *lock = app.navigationBars.buttons[@"Lock"];
    XCTAssertTrue([lock waitForExistenceWithTimeout:10], @"no Lock button");
    [lock tap];
    XCUIElement *locked = app.navigationBars[@"Vault is locked"];
    if (![locked waitForExistenceWithTimeout:30]) {
        [self shot:@"after Lock"];
        [self tree:app name:@"after Lock"];
    }
    XCTAssertTrue(locked.exists, @"not on the lock screen");
}
@end
