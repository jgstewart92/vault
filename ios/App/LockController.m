#import "LockController.h"
#import "ListController.h"
#import "SelftestController.h"
#import "SceneDelegate.h"
#import "Keychain.h"
#import "SecureKeyboard.h"
#import "Ui.h"
#import "Core.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <time.h>

/** The first setup's "Make one for me": the core makes it ("suggest"); it is shown on this screen only,
 *  never on the pasteboard, and Use this password puts it in the two fields: only Make makes the vault. MADE_SECONDS after
 *  it was made it is wiped, with the fields that hold it, and the screen shows only Resume, which makes a new one. */
static const double MADE_SECONDS = 300;
static double nowSeconds(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1e9; }   // counts sleep, as a phone left lying does

@implementation LockController {
    NSString *mode;   // "start", "make", "resume" or "lock"
    UIStackView *column;
    UIScrollView *scroll;
    UILabel *status;
    BOOL triedFaceID;
    NSString *made, *madeSaid;
    BOOL madeChars, madeAgain;
    double madeAt;
    NSTimer *madeTimer;
    UITextField *madeA, *madeB;
}

+ (instancetype)startScreen { LockController *c = [self new]; c->mode = @"start"; return c; }
+ (instancetype)lockScreen { LockController *c = [self new]; c->mode = @"lock"; return c; }

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = [Ui background];
    [self build];
}

/** While Face ID unlock is on, the master password is asked instead every this long, so it stays known (a chosen interval). */
static const NSTimeInterval PRACTICE = 14 * 24 * 3600;

static BOOL practiceDue(void)
{
    NSDate *d = [NSUserDefaults.standardUserDefaults objectForKey:@"practiced"];
    return ![d isKindOfClass:[NSDate class]] || -[d timeIntervalSinceNow] > PRACTICE;
}

+ (void)practiced { [NSUserDefaults.standardUserDefaults setObject:[NSDate date] forKey:@"practiced"]; }

/** The list after an unlock: what opening had to do, else a skipped practice, else a copy elsewhere that is due. */
static void showList(NSString *note, BOOL warns)
{
    if (note.length) {
        ListController *l = [ListController new];
        l.note = note;
        l.noteWarns = warns;
        [SceneDelegate show:l];
        return;
    }
    [Core call:@"copies" args:@{} then:^(NSDictionary *c) {
        ListController *l = [ListController new];
        if ([c[@"due"] isKindOfClass:[NSNumber class]] && [c[@"due"] boolValue]) {
            l.note = [NSString stringWithFormat:@"Copies: %@. Menu › Save a copy elsewhere.", [Core string:c[@"said"]]];
            l.noteWarns = YES;
        }
        [SceneDelegate show:l];
    }];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (![mode isEqualToString:@"lock"] || triedFaceID || ![Keychain hasKey]) return;
    triedFaceID = YES;
    if (!practiceDue()) { [self faceID]; return; }
    [self say:@"Practice: unlock with the master password this time. While Face ID unlock is on, Vault asks for it every 14 days, so it stays known."
        color:[Ui warning]];
}

- (void)say:(NSString *)text color:(UIColor *)color
{
    status.text = text;
    status.textColor = color;
}

- (void)build
{
    [scroll removeFromSuperview];
    column = [Ui column];
    scroll = [Ui scroll:column in:self.view];
    status = [Ui label:@"" font:[Ui small] color:[Ui secondary]];
    __weak LockController *weak = self;
    if ([mode isEqualToString:@"start"]) {
        self.title = @"Vault";
        [column addArrangedSubview:[Ui label:@"No vault on this device yet." font:[Ui body] color:[Ui text]]];
        [column addArrangedSubview:[Ui button:@"Make a new vault" action:^{ LockController *s = weak; s->mode = @"make"; [s build]; }]];
        [column addArrangedSubview:[Ui button:@"Open a vault file" action:^{ [weak pick]; }]];
        [column addArrangedSubview:[Ui label:@"A vault file is passwords.vault from the desktop vault or another phone, brought here through Files "
                                             "(a cable, AirDrop, a USB stick). Nothing in this app goes online."
                                         font:[Ui small] color:[Ui secondary]]];
    } else if ([mode isEqualToString:@"resume"]) {   // the time ran out: nothing but Resume
        self.title = @"";
        [column addArrangedSubview:[Ui button:@"Resume" action:^{ LockController *s = weak; s->mode = @"make"; s->madeAgain = YES; [s build]; }]];
        return;
    } else if ([mode isEqualToString:@"make"]) {
        self.title = @"A new vault";
        [column addArrangedSubview:[Ui label:@"Its master password is the only way in: nothing can recover a forgotten one. It needs at least 12 characters."
                                         font:[Ui body] color:[Ui secondary]]];
        // not marked as a new password: iOS would offer one of its own and keep it in iCloud Keychain
        UITextField *a = [Ui field:@"Master password" secret:YES], *b = [Ui field:@"Again" secret:YES];
        __weak UITextField *weakB = b;
        [SecureKeyboard attachTo:a codeMode:NO doneTitle:@"Next" onDone:^{ [weakB becomeFirstResponder]; }];
        [SecureKeyboard attachTo:b codeMode:NO doneTitle:@"Done" onDone:^{ [weakB resignFirstResponder]; }];
        madeA = a;
        madeB = b;
        [column addArrangedSubview:a];
        [column addArrangedSubview:b];
        [self madeRows];
        [column addArrangedSubview:[Ui button:@"Make" action:^{
            NSString *p = a.text ?: @"", *q = b.text ?: @"";
            if (!p.length) { [weak say:@"Type a master password." color:[Ui error]]; return; }
            if (![p isEqualToString:q]) { [weak say:@"The two do not match." color:[Ui error]]; return; }
            [weak madeForget:NO];
            a.text = @"";
            b.text = @"";
            [weak say:@"Making the vault (a few seconds)…" color:[Ui secondary]];
            [Core call:@"create" args:@{@"password": p} then:^(NSDictionary *r) {
                if ([Core ok:r]) { ListController *list = [ListController new]; list.offerCopy = YES; [SceneDelegate show:list]; }
                else [weak say:[Core error:r] color:[Ui error]];
            }];
        }]];
        [a becomeFirstResponder];
        if (madeAgain) { madeAgain = NO; [self madeFresh]; }
    } else {
        self.title = @"Vault is locked";
        UITextField *pw = [Ui field:@"Master password" secret:YES];
        pw.returnKeyType = UIReturnKeyGo;
        [pw addTarget:self action:@selector(unlockFrom:) forControlEvents:UIControlEventEditingDidEndOnExit];
        __weak UITextField *weakPw = pw;
        [SecureKeyboard attachTo:pw codeMode:NO doneTitle:@"Unlock" onDone:^{ if (weakPw) [weak unlockFrom:weakPw]; }];
        [column addArrangedSubview:pw];
        [column addArrangedSubview:[Ui button:@"Unlock" action:^{ [weak unlockFrom:pw]; }]];
        if ([Keychain hasKey]) [column addArrangedSubview:[Ui button:@"Unlock with Face ID" action:^{ [weak faceID]; }]];
        [column addArrangedSubview:[Ui button:@"Forgot it? Open with the recovery code" action:^{ [weak recover]; }]];
        if (![Keychain hasKey]) [pw becomeFirstResponder];
    }
    [column addArrangedSubview:status];
    if (![mode isEqualToString:@"make"])
        [column addArrangedSubview:[Ui button:@"Self-test (a report to send)" action:^{
            [weak.navigationController pushViewController:[SelftestController new] animated:NO];
        }]];
}

/** The made password's rows under the two fields: Make one for me (Another), the kind, and once made the password, its
 *  bits, the reminder and Use this password. Built again on each change. */
- (void)madeRows
{
    __weak LockController *weak = self;
    [column addArrangedSubview:[Ui button:made.length ? @"Another" : @"Make one for me" action:^{ [weak madeFresh]; }]];
    [column addArrangedSubview:[Ui button:madeChars ? @"8 words instead" : @"20 characters instead" action:^{
        LockController *s = weak; s->madeChars = !s->madeChars; [s madeFresh];
    }]];
    if (!made.length) return;
    UILabel *shown = [Ui label:made font:[UIFont monospacedSystemFontOfSize:24 weight:UIFontWeightRegular] color:[Ui text]];
    shown.userInteractionEnabled = NO;   // nothing to select or copy
    [column addArrangedSubview:shown];
    [column addArrangedSubview:[Ui label:madeSaid font:[Ui small] color:[Ui secondary]]];
    [column addArrangedSubview:[Ui label:@"Write it down or keep it in another password manager now: it is the only way in besides the recovery code."
                                    font:[Ui body] color:[Ui warning]]];
    [column addArrangedSubview:[Ui button:@"Use this password" action:^{   // the two fields only: Make makes the vault
        LockController *s = weak; s->madeA.text = s->made; s->madeB.text = s->made;
    }]];
}

- (void)madeFresh
{
    [self madeForget:NO];
    [Core call:@"suggest" args:@{@"characters": @(madeChars)} then:^(NSDictionary *r) {
        if (![Core ok:r]) { [self say:@"No password could be made: type one of your own." color:[Ui error]]; return; }
        self->made = [Core string:r[@"password"]];
        self->madeSaid = [Core string:r[@"said"]];
        self->madeAt = nowSeconds();
        NSString *keepA = self->madeA.text, *keepB = self->madeB.text;
        [self build];   // the rows again, the typed fields kept
        self->madeA.text = keepA;
        self->madeB.text = keepB;
        __weak LockController *weak = self;
        self->madeTimer = [NSTimer scheduledTimerWithTimeInterval:1 repeats:YES block:^(NSTimer *t) { [weak madeTick]; }];
    }];
}

- (void)madeTick
{
    if (!made.length || nowSeconds() - madeAt < MADE_SECONDS) return;
    [self madeForget:YES];
    mode = @"resume";
    [self build];
}

/** Wiped, with the fields that hold it (NSString cannot be overwritten: dropped, as the master password is). */
- (void)madeForget:(BOOL)gone
{
    [madeTimer invalidate];
    madeTimer = nil;
    if (made.length) {
        if ([madeA.text containsString:made]) madeA.text = @"";
        if ([madeB.text containsString:made]) madeB.text = @"";
    }
    made = nil;
    madeSaid = nil;
    (void)gone;
}

- (void)viewWillDisappear:(BOOL)animated
{
    [super viewWillDisappear:animated];
    [self madeForget:NO];   // a made password goes with its screen
}

- (void)unlockFrom:(UITextField *)pw
{
    NSString *p = pw.text ?: @"";
    if (!p.length) return;
    pw.text = @"";
    [self say:@"Opening…" color:[Ui secondary]];
    __weak LockController *weak = self;
    [Core call:@"unlock" args:@{@"password": p} then:^(NSDictionary *r) {
        if (![Core ok:r]) { [weak say:[Core error:r] color:[Ui error]]; return; }
        [LockController practiced];
        showList([Core string:r[@"note"]], YES);
    }];
}

- (void)faceID
{
    __weak LockController *weak = self;
    [Keychain readKey:@"Unlock Vault" then:^(NSString *hex, NSString *why) {
        if (!hex) { [weak say:[@"Face ID: " stringByAppendingString:why ?: @"no"] color:[Ui secondary]]; return; }
        [Core call:@"unlock" args:@{@"key": hex} then:^(NSDictionary *r) {
            if ([Core ok:r]) {
                NSString *note = [Core string:r[@"note"]];
                if (!note.length && practiceDue())
                    note = @"The master password was not practiced: if it is not remembered, change it now (Menu), while Face ID still opens the vault.";
                showList(note, YES);
                return;
            }
            [Keychain forget];   // the master password changed since: the kept key is no use
            [weak say:@"Face ID unlock was turned off: the master password changed. Unlock with it, then turn Face ID unlock on again (menu)."
                color:[Ui warning]];
        }];
    }];
}

// ---- the master password forgotten: the recovery code opens the vault, then a new master password is set ----

- (void)recover
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Open with the recovery code" message:nil
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *f) {
        f.placeholder = @"Recovery code";
        f.secureTextEntry = YES;   // a secret: no keyboard learning, no screen recording of it
        [SecureKeyboard attachTo:f codeMode:YES doneTitle:nil onDone:nil];
    }];
    __weak UIAlertController *weakAlert = a;
    __weak LockController *weak = self;
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Open" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        NSString *code = weakAlert.textFields.firstObject.text ?: @"";
        [weak say:@"Opening…" color:[Ui secondary]];
        [Core call:@"unlock" args:@{@"code": code} then:^(NSDictionary *r) {
            if (![Core ok:r]) { [weak say:[Core error:r] color:[Ui error]]; return; }
            [weak renew];
        }];
    }]];
    a.view.tintColor = [Ui focus];
    [self presentViewController:a animated:NO completion:nil];
}

- (void)renew
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Opened: a new master password"
        message:@"The recovery code opened the vault. From now on it opens with this master password, and the code keeps working."
        preferredStyle:UIAlertControllerStyleAlert];
    for (NSString *p in @[@"New master password", @"Again"])
        [a addTextFieldWithConfigurationHandler:^(UITextField *f) {
            f.placeholder = p;
            f.secureTextEntry = YES;
            [SecureKeyboard attachTo:f codeMode:NO doneTitle:nil onDone:nil];
        }];
    __weak UIAlertController *weakAlert = a;
    __weak LockController *weak = self;
    [a addAction:[UIAlertAction actionWithTitle:@"Set it" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        NSArray<UITextField *> *f = weakAlert.textFields;
        NSString *p = f[0].text ?: @"", *q = f[1].text ?: @"";
        void (^relock)(NSString *) = ^(NSString *why) {
            [Core call:@"lock" args:nil then:^(NSDictionary *r) { [weak say:why color:[Ui error]]; }];
        };
        if (!p.length || ![p isEqualToString:q]) { relock(@"The two were empty or did not match: open with the code again."); return; }
        [Core call:@"passwd" args:@{@"password": p} then:^(NSDictionary *r) {
            if (![Core ok:r]) { relock([Core error:r]); return; }
            [Keychain forget];   // a key kept for the old password opens nothing now
            [LockController practiced];
            showList(@"The new master password is set, and the recovery code keeps working.", NO);
        }];
    }]];
    a.view.tintColor = [Ui focus];
    [self presentViewController:a animated:NO completion:nil];
}

// ---- a vault file brought in: the first vault on this device ----

- (void)pick
{
    UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeItem] asCopy:YES];
    p.delegate = self;
    [self presentViewController:p animated:NO completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)picker didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls
{
    NSData *data = [NSData dataWithContentsOfURL:urls.firstObject];
    [NSFileManager.defaultManager removeItemAtURL:urls.firstObject error:nil];
    if (data.length < 8 || memcmp(data.bytes, "vaultv", 6)) {   // a vault file of any format: which ones open is the core's to say
        [self say:@"That is not a vault file. A Bitwarden export goes in through the menu's Import, after making a vault." color:[Ui error]];
        return;
    }
    if ([Core exists]) { [self say:@"This device has a vault already: bring the file in with the menu's merge." color:[Ui error]]; return; }
    NSError *error = nil;
    if (![data writeToURL:[Core fileURL] options:NSDataWritingAtomic | NSDataWritingFileProtectionComplete error:&error]) {
        [self say:error.localizedDescription color:[Ui error]];
        return;
    }
    mode = @"lock";
    [self build];
    [self say:@"Vault file brought in: unlock it with its master password." color:[Ui success]];
}
@end
