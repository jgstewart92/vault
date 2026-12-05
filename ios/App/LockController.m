#import "LockController.h"
#import "ListController.h"
#import "SelftestController.h"
#import "SceneDelegate.h"
#import "Keychain.h"
#import "Ui.h"
#import "Core.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

@implementation LockController {
    NSString *mode;   // "start", "make" or "lock"
    UIStackView *column;
    UIScrollView *scroll;
    UILabel *status;
    BOOL triedFaceID;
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
    } else if ([mode isEqualToString:@"make"]) {
        self.title = @"A new vault";
        [column addArrangedSubview:[Ui label:@"Its master password is the only way in: nothing can recover a forgotten one."
                                         font:[Ui body] color:[Ui secondary]]];
        // not marked as a new password: iOS would offer one of its own and keep it in iCloud Keychain
        UITextField *a = [Ui field:@"Master password" secret:YES], *b = [Ui field:@"Again" secret:YES];
        [column addArrangedSubview:a];
        [column addArrangedSubview:b];
        [column addArrangedSubview:[Ui button:@"Make" action:^{
            NSString *p = a.text ?: @"", *q = b.text ?: @"";
            if (!p.length) { [weak say:@"Type a master password." color:[Ui error]]; return; }
            if (![p isEqualToString:q]) { [weak say:@"The two do not match." color:[Ui error]]; return; }
            a.text = @"";
            b.text = @"";
            [weak say:@"Making the vault (a few seconds)…" color:[Ui secondary]];
            [Core call:@"create" args:@{@"password": p} then:^(NSDictionary *r) {
                if ([Core ok:r]) { ListController *list = [ListController new]; list.offerCopy = YES; [SceneDelegate show:list]; }
                else [weak say:[Core error:r] color:[Ui error]];
            }];
        }]];
        [a becomeFirstResponder];
    } else {
        self.title = @"Vault is locked";
        UITextField *pw = [Ui field:@"Master password" secret:YES];
        pw.returnKeyType = UIReturnKeyGo;
        [pw addTarget:self action:@selector(unlockFrom:) forControlEvents:UIControlEventEditingDidEndOnExit];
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
        f.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        f.autocorrectionType = UITextAutocorrectionTypeNo;
        f.spellCheckingType = UITextSpellCheckingTypeNo;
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
        [a addTextFieldWithConfigurationHandler:^(UITextField *f) { f.placeholder = p; f.secureTextEntry = YES; }];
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
