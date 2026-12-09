#import "ListController.h"
#import "ItemController.h"
#import "EditController.h"
#import "GeneratorController.h"
#import "SelftestController.h"
#import "LockController.h"
#import "SceneDelegate.h"
#import "Keychain.h"
#import "SecureKeyboard.h"
#import "Ui.h"
#import "Core.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

static NSArray<NSArray<NSString *> *> *filters(void)
{
    return @[@[@"All", @""], @[@"Favorites", @"favorites"], @[@"Logins", @"logins"], @[@"Notes", @"notes"], @[@"Cards", @"cards"],
             @[@"Identities", @"identities"], @[@"Trash", @"trash"]];
}

static NSString *kind(NSInteger type)
{
    NSArray *k = @[@"item", @"login", @"note", @"card", @"identity", @"SSH key"];
    return type >= 0 && type < (NSInteger)k.count ? k[type] : @"item";
}

@implementation ListController {
    NSArray<NSDictionary *> *rows;
    NSString *filter, *query, *picking, *exported;
    UISearchController *search;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"Vault";
    filter = @"";
    query = @"";
    self.tableView.backgroundColor = [Ui background];
    self.tableView.separatorColor = [Ui separator];
    search = [[UISearchController alloc] initWithSearchResultsController:nil];
    search.searchResultsUpdater = self;
    search.obscuresBackgroundDuringPresentation = NO;
    search.searchBar.placeholder = @"Search";
    self.navigationItem.searchController = search;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Lock" style:UIBarButtonItemStylePlain target:self action:@selector(lock)];
    [self menus];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self reload];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (!self.offerCopy) return;
    self.offerCopy = NO;   // setup's last step, once: a copy elsewhere now, or not now (the note says when one is due)
    __weak ListController *weak = self;
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"One more step: a copy elsewhere"
        message:@"A copy away from this phone keeps the vault when the phone is lost or broken: iCloud Drive, a computer, another "
                 "app's storage. It opens with the same master password." preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"Not now" style:UIAlertActionStyleCancel handler:^(UIAlertAction *x) {
        weak.note = @"Not now: the menu's Save a copy elsewhere makes one later.";
        weak.noteWarns = NO;
        [weak reload];
    }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Save a copy now" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) { [weak saveCopy]; }]];
    a.view.tintColor = [Ui focus];
    [self presentViewController:a animated:NO completion:nil];
}

- (void)lock
{
    [Core call:@"lock" args:nil then:^(NSDictionary *r) { [SceneDelegate show:[LockController lockScreen]]; }];
}

- (void)menus
{
    __weak ListController *weak = self;
    NSMutableArray *kinds = [NSMutableArray array];
    for (NSArray<NSString *> *f in filters()) {
        UIAction *a = [UIAction actionWithTitle:f[0] image:nil identifier:nil handler:^(UIAction *x) {
            ListController *s = weak;
            s->filter = f[1];
            s.title = f[1].length ? f[0] : @"Vault";
            [s menus];
            [s reload];
        }];
        if ([filter isEqualToString:f[1]]) a.state = UIMenuElementStateOn;   // the chosen one: a checkmark, not colour alone
        [kinds addObject:a];
    }
    UIMenu *show = [UIMenu menuWithTitle:@"Show" image:nil identifier:nil options:UIMenuOptionsDisplayInline children:kinds];
    NSMutableArray *made = [NSMutableArray array];
    for (NSInteger t = 1; t <= 4; t++)
        [made addObject:[UIAction actionWithTitle:[@"New " stringByAppendingString:kind(t)] image:nil identifier:nil handler:^(UIAction *x) {
            [weak.navigationController pushViewController:[EditController itemOfType:t] animated:NO];
        }]];
    [made addObject:[UIAction actionWithTitle:@"Password generator" image:nil identifier:nil handler:^(UIAction *x) {
        [weak.navigationController pushViewController:[GeneratorController new] animated:NO];
    }]];
    UIMenu *create = [UIMenu menuWithTitle:@"" image:nil identifier:nil options:UIMenuOptionsDisplayInline children:made];
    UIMenu *files = [UIMenu menuWithTitle:@"" image:nil identifier:nil options:UIMenuOptionsDisplayInline children:@[
        [UIAction actionWithTitle:@"Import from Bitwarden or another manager" image:nil identifier:nil handler:^(UIAction *x) { [weak pick:@"import"]; }],
        [UIAction actionWithTitle:@"Bring in another vault file (merge)" image:nil identifier:nil handler:^(UIAction *x) { [weak pick:@"merge"]; }],
        [UIAction actionWithTitle:@"Save a copy elsewhere" image:nil identifier:nil handler:^(UIAction *x) { [weak saveCopy]; }],
        [UIAction actionWithTitle:@"Check a copy you kept" image:nil identifier:nil handler:^(UIAction *x) { [weak pick:@"check"]; }],
        [UIAction actionWithTitle:@"Export, not encrypted" image:nil identifier:nil handler:^(UIAction *x) { [weak exportPlain]; }],
    ]];
    NSString *face = [Keychain hasKey] ? @"Face ID unlock: on (tap to turn off)" : @"Face ID unlock: off (tap to turn on)";
    NSString *kbd = [SecureKeyboard enabled] ? @"Keyboard: Vault secure (tap for system default)" : @"Keyboard: System default (tap for Vault secure)";
    UIMenu *safety = [UIMenu menuWithTitle:@"" image:nil identifier:nil options:UIMenuOptionsDisplayInline children:@[
        [UIAction actionWithTitle:face image:nil identifier:nil handler:^(UIAction *x) { [weak faceID]; }],
        [UIAction actionWithTitle:kbd image:nil identifier:nil handler:^(UIAction *x) { [weak keyboardSwitch]; }],
        [UIAction actionWithTitle:@"Change the master password" image:nil identifier:nil handler:^(UIAction *x) { [weak changePassword]; }],
        [UIAction actionWithTitle:@"Recovery code" image:nil identifier:nil handler:^(UIAction *x) { [weak recoveryCode]; }],
        [UIAction actionWithTitle:@"Check the vault file" image:nil identifier:nil handler:^(UIAction *x) { [weak check]; }],
        [UIAction actionWithTitle:@"Self-test (a report to send)" image:nil identifier:nil handler:^(UIAction *x) {
            [weak.navigationController pushViewController:[SelftestController new] animated:NO];
        }],
    ]];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Menu"
        menu:[UIMenu menuWithTitle:@"" children:@[show, create, files, safety]]];
}

- (void)updateSearchResultsForSearchController:(UISearchController *)controller
{
    query = controller.searchBar.text ?: @"";
    self.note = nil;
    [self reload];
}

- (void)reload
{
    NSString *q = query, *f = filter;
    NSMutableDictionary *args = [NSMutableDictionary dictionaryWithObject:q forKey:@"query"];
    if (f.length) args[@"filter"] = f;
    __weak ListController *weak = self;
    [Core call:@"list" args:args then:^(NSDictionary *r) {
        ListController *s = weak;
        if (!s) return;
        if ([[Core error:r] isEqualToString:@"locked"]) { [SceneDelegate show:[LockController lockScreen]]; return; }
        NSArray *items = [r[@"items"] isKindOfClass:[NSArray class]] ? r[@"items"] : @[];
        s->rows = [items sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            NSComparisonResult n = [[Core string:a[@"name"]] localizedStandardCompare:[Core string:b[@"name"]]];
            return n != NSOrderedSame ? n : [[Core string:a[@"username"]] localizedStandardCompare:[Core string:b[@"username"]]];
        }];
        [s.tableView reloadData];
        NSString *count = !s->rows.count ? (q.length ? @"No item holds every word searched." :
                          @"Nothing here yet: Menu › New login, or Menu › Import.") :
                          [NSString stringWithFormat:@"%lu item%@", (unsigned long)s->rows.count, s->rows.count == 1 ? @"" : @"s"];
        /* a warning stands above the count; any other note stands where the count does */
        NSString *line = !s.note.length ? count : s.noteWarns ? [NSString stringWithFormat:@"%@\n%@", s.note, count] : s.note;
        UILabel *foot = [Ui label:line font:[Ui small] color:s.note.length ? (s.noteWarns ? [Ui warning] : [Ui success]) : [Ui secondary]];
        CGFloat w = s.tableView.bounds.size.width - 32;
        foot.frame = CGRectMake(16, 0, w, MAX(60, [foot sizeThatFits:CGSizeMake(w, CGFLOAT_MAX)].height + 16));
        s.tableView.tableFooterView = foot;
    }];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return (NSInteger)rows.count; }

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path
{
    UITableViewCell *c = [tableView dequeueReusableCellWithIdentifier:@"row"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"row"];
    NSDictionary *r = rows[(NSUInteger)path.row];
    c.backgroundColor = [Ui background];
    c.textLabel.textColor = [Ui text];
    c.textLabel.font = [Ui body];
    c.detailTextLabel.textColor = [Ui secondary];
    c.detailTextLabel.font = [Ui small];
    c.textLabel.text = [[Core string:r[@"name"]] stringByAppendingString:[r[@"favorite"] boolValue] ? @"  ★" : @""];
    NSString *user = [Core string:r[@"username"]];
    c.detailTextLabel.text = user.length ? user : kind([r[@"type"] integerValue]);
    return c;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path
{
    [tableView deselectRowAtIndexPath:path animated:NO];
    [self.navigationController pushViewController:[ItemController itemWithId:[Core string:rows[(NSUInteger)path.row][@"id"]]] animated:NO];
}

// ---- files ----

- (void)pick:(NSString *)what
{
    picking = what;
    UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeItem] asCopy:YES];
    p.delegate = self;
    [self presentViewController:p animated:NO completion:nil];
}

- (void)share:(NSURL *)file as:(NSString *)what
{
    picking = what;
    exported = file.path;
    UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForExportingURLs:@[file] asCopy:YES];
    p.delegate = self;
    [self presentViewController:p animated:NO completion:nil];
}

/** What is left of a plain-text file: zeros, then nothing. */
static void blank(NSString *path)
{
    if (!path) return;
    NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:path];
    unsigned long long size = [[NSFileManager.defaultManager attributesOfItemAtPath:path error:nil] fileSize];
    if (h && size) { [h writeData:[NSMutableData dataWithLength:(NSUInteger)size]]; [h synchronizeFile]; [h closeFile]; }
    [NSFileManager.defaultManager removeItemAtPath:path error:nil];
}

static NSString *exportPath(void) { return [NSTemporaryDirectory() stringByAppendingPathComponent:@"vault-export.json"]; }

+ (void)dropLeftExport { blank(exportPath()); }

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller
{
    if ([picking isEqualToString:@"export"] || [picking isEqualToString:@"copy"]) { blank(exported); exported = nil; }
}

- (void)documentPicker:(UIDocumentPickerViewController *)picker didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls
{
    __weak ListController *weak = self;
    if ([picking isEqualToString:@"export"]) {   // the copy is where the person chose: ours goes
        blank(exported);
        exported = nil;
        self.note = @"Saved where you chose.";
        self.noteWarns = NO;
        [self reload];
        return;
    }
    if ([picking isEqualToString:@"copy"]) {   // read back where it went, then recorded; ours goes
        NSData *mine = [NSData dataWithContentsOfFile:exported];
        NSURL *there = urls.firstObject;
        BOOL scoped = [there startAccessingSecurityScopedResource];
        NSData *back = there ? [NSData dataWithContentsOfURL:there] : nil;
        if (scoped) [there stopAccessingSecurityScopedResource];
        blank(exported);
        exported = nil;
        if (!mine.length || ![back isEqualToData:mine]) {
            self.note = @"The copy is saved where you chose, but it could not be read back here, so it is not counted as a copy elsewhere.";
            self.noteWarns = YES;
            [self reload];
            return;
        }
        BOOL here = [there.path containsString:@"/File Provider Storage/"] || [there.path hasPrefix:NSHomeDirectory()];
        [Core call:@"copied" args:@{@"how": here ? @"same disk" : @"iphone", @"place": there.lastPathComponent ?: @""} then:^(NSDictionary *r) {
            weak.note = here ? @"A copy is saved and read back, on this iPhone: a lost or broken phone takes both. Save one to iCloud Drive or a computer too."
                             : @"A copy is saved and read back whole. It opens with the master password, in Vault on any device.";
            weak.noteWarns = here || ![Core ok:r];
            if (![Core ok:r]) weak.note = [@"The copy is saved, but not recorded: " stringByAppendingString:[Core error:r]];
            [weak reload];
        }];
        return;
    }
    NSURL *url = urls.firstObject;
    NSData *data = [NSData dataWithContentsOfURL:url];
    if ([picking isEqualToString:@"import"]) {
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
        [self importData:data ?: [NSData data] password:nil];
        return;
    }
    if (data.length < 8 || memcmp(data.bytes, "vaultv", 6)) {   // any format: the core says which ones it reads
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
        [Ui tell:self title:@"Not a vault file" message:@"An export of another manager goes in through Import."];
        return;
    }
    void (^gone)(void) = ^{
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
        [NSFileManager.defaultManager removeItemAtPath:[url.path stringByAppendingString:@".lock"] error:nil];
    };
    void (^merged)(NSDictionary *) = ^(NSDictionary *r) {
        weak.note = [NSString stringWithFormat:@"Merged: %@ new, %@ newer, %@ kept both ways.", r[@"added"], r[@"updated"], r[@"conflicts"]];
        weak.noteWarns = NO;
        [weak reload];
    };
    if ([picking isEqualToString:@"check"]) {   // read with this vault's key, here, from the picker's own copy of it
        [Core call:@"checkcopy" args:@{@"path": url.path} then:^(NSDictionary *r) {
            if (![Core ok:r]) { gone(); [Ui tell:weak title:@"Not checked" message:[Core error:r]]; return; }
            if (![r[@"opens"] boolValue]) { gone(); [Ui tell:weak title:@"The copy does not open" message:[Core string:r[@"report"]]]; return; }
            [Ui ask:weak title:@"The copy opens" message:[Core string:r[@"report"]] yes:@"Merge it" then:^{
                [Core call:@"merge" args:@{@"path": url.path} then:^(NSDictionary *m) {
                    gone();
                    if (![Core ok:m]) { [Ui tell:weak title:@"Not merged" message:[Core error:m]]; return; }
                    merged(m);
                }];
            }];
        }];
        return;
    }
    [Core call:@"merge" args:@{@"path": url.path} then:^(NSDictionary *k) {   // a copy of this vault opens with its key
        if ([Core ok:k]) { gone(); merged(k); return; }
        if (![[Core error:k] containsString:@"not with this vault's key"]) { gone(); [Ui tell:weak title:@"Not merged" message:[Core error:k]]; return; }
        [weak askOther:url];
    }];
}

- (void)askOther:(NSURL *)url
{
    __weak ListController *weak = self;
    [Ui password:self title:@"Master password of that vault file" then:^(NSString *password) {
        [Core call:@"merge" args:@{@"path": url.path, @"password": password} then:^(NSDictionary *r) {
            [NSFileManager.defaultManager removeItemAtURL:url error:nil];
            [NSFileManager.defaultManager removeItemAtPath:[url.path stringByAppendingString:@".lock"] error:nil];
            if (![Core ok:r]) { [Ui tell:weak title:@"Not merged" message:[Core error:r]]; return; }
            weak.note = [NSString stringWithFormat:@"Merged: %@ new, %@ newer.", r[@"added"], r[@"updated"]];
            weak.noteWarns = NO;
            [weak reload];
        }];
    }];
}

- (void)saveCopy
{
    NSURL *copy = [[NSURL fileURLWithPath:NSTemporaryDirectory()] URLByAppendingPathComponent:@"passwords.vault"];
    [NSFileManager.defaultManager removeItemAtURL:copy error:nil];
    NSError *error = nil;
    if (![NSFileManager.defaultManager copyItemAtURL:[Core fileURL] toURL:copy error:&error]) { [Ui tell:self title:@"No copy" message:error.localizedDescription]; return; }
    exported = copy.path;
    [self share:copy as:@"copy"];
}

- (void)exportPlain
{
    __weak ListController *weak = self;
    [Ui ask:self title:@"Export everything, not encrypted?" message:@"The file will hold every password as plain text. Keep it only as long as needed, then delete it."
        yes:@"Export" then:^{
        [Ui password:weak title:@"Export: the master password first" then:^(NSString *master) {
            NSString *path = exportPath();
            [Core call:@"export" args:@{@"path": path, @"master": master} then:^(NSDictionary *r) {
                if (![Core ok:r]) { blank(path); [Ui tell:weak title:@"Not exported" message:[Core error:r]]; return; }
                [weak share:[NSURL fileURLWithPath:path] as:@"export"];
            }];
        }];
    }];
}

// ---- the master password, Face ID, the file ----

- (void)keyboardSwitch
{
    BOOL next = ![SecureKeyboard enabled];
    [SecureKeyboard setEnabled:next];
    [self menus];
    [Ui tell:self title:next ? @"Vault secure keyboard is on" : @"System default keyboard is on"
     message:next ? @"Secret fields use Vault's built-in keyboard instead of the system or third-party keyboards."
                  : @"Secret fields use the system default keyboard. Tap Use Vault keyboard above the keyboard to switch back."];
}

- (void)faceID
{
    __weak ListController *weak = self;
    if ([Keychain hasKey]) { [Keychain forget]; [self menus]; [Ui tell:self title:@"Face ID unlock is off" message:nil]; return; }
    [Ui password:self title:@"Master password, to turn on Face ID unlock" then:^(NSString *password) {
        [Core call:@"verify" args:@{@"master": password} then:^(NSDictionary *v) {
            if (![v[@"right"] boolValue]) { [Ui tell:weak title:@"Wrong master password" message:nil]; return; }
            [Core call:@"key" args:nil then:^(NSDictionary *r) {
                NSString *why = [Core ok:r] ? [Keychain storeKey:[Core string:r[@"key"]]] : [Core error:r];
                [weak menus];
                [Ui tell:weak title:why ? @"Face ID unlock is not on" : @"Face ID unlock is on"
                 message:why ?: @"The vault's key is kept in this device's Keychain behind Face ID (never synced). AutoFill uses it too."];
            }];
        }];
    }];
}

/** A recovery code: what it is first (and that a new one replaces the one made before), then the code, shown this once. */
- (void)recoveryCode
{
    __weak ListController *weak = self;
    [Core call:@"status" args:nil then:^(NSDictionary *s) {
        BOOL had = [s[@"hasCode"] isKindOfClass:[NSNumber class]] && [s[@"hasCode"] boolValue];
        NSString *what = had ? @"This vault has a recovery code. A new one replaces it: the old one will open only backups made before now."
            : @"A 256-bit post-quantum (ML-KEM-1024) recovery code opens this vault when the master password is forgotten, "
               "and keeps working across master password changes (format 4, Vault 0.8.0 or later).";
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Recovery code" message:what preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        [a addAction:[UIAlertAction actionWithTitle:had ? @"Make a new one" : @"Make one" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
          [Ui password:weak title:@"A recovery code: the master password first" then:^(NSString *master) {
            [Core call:@"makecode" args:@{@"master": master} then:^(NSDictionary *r) {
                if (![Core ok:r]) { [Ui tell:weak title:@"No code made" message:[Core error:r]]; return; }
                NSString *sheet = [Core string:r[@"sheet"]];
                NSString *text = [NSString stringWithFormat:@"%@\n\nWrite it on paper and keep it apart from this phone: whoever has it "
                    "opens the vault. It takes effect when you tap Written down. If the master password is forgotten: on the lock "
                    "screen, \"Forgot it? Open with the recovery code\", this code, then a new master password.%@", [Core string:r[@"code"]],
                    had ? @"\n\nThe code made before then opens only backups made before." : @""];
                UIAlertController *c = [UIAlertController alertControllerWithTitle:@"Recovery code: shown this once" message:text
                                                                    preferredStyle:UIAlertControllerStyleAlert];
                __block UIAlertController *shown = c;   // held while the print sheet is up, to show the code again; let go at the answer
                [c addAction:[UIAlertAction actionWithTitle:@"Not now" style:UIAlertActionStyleCancel handler:^(UIAlertAction *x) {
                    shown = nil;
                    weak.note = had ? @"No new code: the one made before still opens the vault." : @"No code was made.";
                    weak.noteWarns = NO;
                    [weak reload];
                }]];
                [c addAction:[UIAlertAction actionWithTitle:@"Written down" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
                    shown = nil;
                    [Core call:@"keepcode" args:nil then:^(NSDictionary *k) {   // only now in force
                        if (![Core ok:k]) { [Ui tell:weak title:@"No new code" message:[Core error:k]]; return; }
                        NSString *note = [Core string:k[@"note"]];
                        weak.note = note.length ? note : @"The new recovery code is in force.";
                        weak.noteWarns = note.length > 0;
                        [weak reload];
                    }];
                }]];
                [c addAction:[UIAlertAction actionWithTitle:@"Print a page" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
                    if (!UIPrintInteractionController.printingAvailable) {   // no printing here: said, then the code again
                        UIAlertController *no = [UIAlertController alertControllerWithTitle:nil
                            message:@"This device can't print. Write the code down." preferredStyle:UIAlertControllerStyleAlert];
                        [no addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:^(UIAlertAction *y) {
                            if (shown) [weak presentViewController:shown animated:NO completion:nil];
                        }]];
                        no.view.tintColor = [Ui focus];
                        [weak presentViewController:no animated:NO completion:nil];
                        return;
                    }
                    // the system's print sheet (a printer, or Save to Files as PDF); the code is shown again after it
                    UIPrintInteractionController *print = UIPrintInteractionController.sharedPrintController;
                    UIPrintInfo *info = UIPrintInfo.printInfo;
                    info.outputType = UIPrintInfoOutputGrayscale;
                    info.jobName = @"Vault recovery code";
                    print.printInfo = info;
                    UISimpleTextPrintFormatter *page = [[UISimpleTextPrintFormatter alloc] initWithText:sheet];
                    page.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
                    page.perPageContentInsets = UIEdgeInsetsMake(54, 54, 54, 54);
                    print.printFormatter = page;
                    [print presentAnimated:NO completionHandler:^(UIPrintInteractionController *p, BOOL done, NSError *e) {
                        p.printFormatter = nil;
                        if (shown) [weak presentViewController:shown animated:NO completion:nil];
                    }];
                }]];
                c.view.tintColor = [Ui focus];
                [weak presentViewController:c animated:NO completion:nil];
            }];
          }];
        }]];
        a.view.tintColor = [Ui focus];
        [weak presentViewController:a animated:NO completion:nil];
    }];
}

/// An export brought in; a Bitwarden export protected by a file password asks for it, again after a wrong one.
- (void)importData:(NSData *)data password:(nullable NSString *)password
{
    __weak ListController *weak = self;
    [Core importData:data password:password then:^(BOOL ok, BOOL ask, NSString *report) {
        if (ask) { [weak askFilePassword:report then:^(NSString *typed) { [weak importData:data password:typed]; }]; return; }
        if (!ok) { [Ui tell:weak title:@"Not imported" message:report]; return; }
        weak.note = [report stringByAppendingString:password ? @" Delete the export file now: it holds every password behind its file password alone."
                                                             : @" Delete the export file now: it is not encrypted."];
        [weak reload];
    }];
}

/// The file password chosen in Bitwarden when the export was made; why says why it is asked (none yet, or a wrong one).
- (void)askFilePassword:(NSString *)why then:(void (^)(NSString *typed))then
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"File password of the export" message:why preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *f) {
        f.placeholder = @"File password";
        f.secureTextEntry = YES;
        [SecureKeyboard attachTo:f codeMode:NO doneTitle:nil onDone:nil];
    }];
    __weak UIAlertController *weakAlert = a;
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Import" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        then(weakAlert.textFields.firstObject.text ?: @"");
    }]];
    a.view.tintColor = [Ui focus];
    [self presentViewController:a animated:NO completion:nil];
}

- (void)changePassword
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Change the master password" message:nil preferredStyle:UIAlertControllerStyleAlert];
    for (NSString *p in @[@"Master password now", @"New master password", @"New, again"])
        [a addTextFieldWithConfigurationHandler:^(UITextField *f) {
            f.placeholder = p;
            f.secureTextEntry = YES;
            [SecureKeyboard attachTo:f codeMode:NO doneTitle:nil onDone:nil];
        }];
    __weak UIAlertController *weakAlert = a;
    __weak ListController *weak = self;
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Change" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        NSArray<UITextField *> *f = weakAlert.textFields;
        NSString *old = f[0].text ?: @"", *p = f[1].text ?: @"", *q = f[2].text ?: @"";
        if (!p.length || ![p isEqualToString:q]) { [Ui tell:weak title:@"Nothing changed" message:@"The new ones are empty or do not match."]; return; }
        [Core call:@"passwd" args:@{@"master": old, @"password": p} then:^(NSDictionary *r) {
            if (![Core ok:r]) { [Ui tell:weak title:@"Nothing changed" message:[Core error:r]]; return; }
            BOOL had = [Keychain hasKey];
            [Keychain forget];   // the kept key belonged to the old password
            [weak menus];
            NSString *said = had ? @"Backups made before now still open with the old password. Face ID unlock is off: turn it on again in the menu."
                                 : @"Backups made before now still open with the old password.";
            NSString *note = [Core string:r[@"note"]];   // the recovery code dropped
            if (note.length) said = [NSString stringWithFormat:@"%@\n\n%@ (Menu › Recovery code).", said, note];
            [Ui tell:weak title:@"Changed" message:said];
        }];
    }]];
    a.view.tintColor = [Ui focus];
    [self presentViewController:a animated:NO completion:nil];
}

- (void)check
{
    __weak ListController *weak = self;
    [Core call:@"check" args:nil then:^(NSDictionary *r) {
        [Ui tell:weak title:@"The vault file" message:[Core string:r[@"report"]].length ? [Core string:r[@"report"]] : [Core error:r]];
    }];
}
@end
