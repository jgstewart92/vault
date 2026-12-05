#import "ItemController.h"
#import "EditController.h"
#import "SceneDelegate.h"
#import "LockController.h"
#import "Ui.h"
#import "Core.h"

static NSArray<NSArray<NSString *> *> *cardFields(void)
{
    return @[@[@"cardholderName", @"Cardholder"], @[@"brand", @"Brand"], @[@"number", @"Number"], @[@"expMonth", @"Expiry month"],
             @[@"expYear", @"Expiry year"], @[@"code", @"Security code"]];
}

static NSArray<NSArray<NSString *> *> *identityFields(void)
{
    return @[@[@"title", @"Title"], @[@"firstName", @"First name"], @[@"middleName", @"Middle name"], @[@"lastName", @"Last name"],
             @[@"username", @"User"], @[@"company", @"Company"], @[@"email", @"Email"], @[@"phone", @"Phone"], @[@"address1", @"Address"],
             @[@"address2", @"Address 2"], @[@"address3", @"Address 3"], @[@"city", @"City"], @[@"state", @"State"],
             @[@"postalCode", @"Postal code"], @[@"country", @"Country"], @[@"ssn", @"SSN"], @[@"passportNumber", @"Passport"],
             @[@"licenseNumber", @"License"]];
}

static BOOL secretKey(NSString *key) { return [@[@"number", @"code", @"ssn", @"passportNumber", @"licenseNumber"] containsObject:key]; }

@interface Row : NSObject
@property (copy, nonatomic) NSString *label, *value;
@property (nonatomic) BOOL secret, shown, code;
@end
@implementation Row
@end

@implementation ItemController {
    NSString *itemId, *master, *folder;
    NSDictionary *item;
    NSMutableArray<Row *> *rows;
    NSArray<NSString *> *actions;
    BOOL closed, trashed, fetching;
    NSTimer *timer;
    NSInteger left;
}

+ (instancetype)itemWithId:(NSString *)identifier
{
    ItemController *c = [[self alloc] initWithStyle:UITableViewStyleInsetGrouped];
    c->itemId = identifier;
    return c;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.tableView.backgroundColor = [Ui background];
    self.tableView.separatorColor = [Ui separator];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self load:nil];
}

- (void)viewWillDisappear:(BOOL)animated
{
    [super viewWillDisappear:animated];
    [timer invalidate];
    timer = nil;
}

- (void)say:(NSString *)text color:(UIColor *)color
{
    UILabel *foot = [Ui label:text font:[Ui small] color:color];
    foot.frame = CGRectMake(16, 0, self.tableView.bounds.size.width - 32, 60);
    self.tableView.tableFooterView = foot;
}

- (void)load:(NSString *)note
{
    NSMutableDictionary *args = [NSMutableDictionary dictionaryWithObject:itemId forKey:@"id"];
    if (master) args[@"master"] = master;
    __weak ItemController *weak = self;
    [Core call:@"item" args:args then:^(NSDictionary *r) {
        ItemController *s = weak;
        if (!s) return;
        NSString *e = [Core error:r];
        if ([e hasPrefix:@"reprompt"]) { s->master = nil; [s load:@"Wrong master password."]; return; }
        if ([e isEqualToString:@"locked"]) { [SceneDelegate show:[LockController lockScreen]]; return; }
        if (![Core ok:r]) { [s.navigationController popViewControllerAnimated:NO]; return; }
        [s show:r];
        if (note) [s say:note color:[note hasPrefix:@"Wrong"] ? [Ui error] : [Ui success]];
    }];
}

- (void)add:(NSString *)label value:(NSString *)value secret:(BOOL)secret
{
    if (!value.length) return;
    Row *r = [Row new];
    r.label = label;
    r.value = value;
    r.secret = secret;
    [rows addObject:r];
}

- (void)show:(NSDictionary *)r
{
    item = r[@"item"];
    folder = [Core string:r[@"folder"]];
    closed = [r[@"closed"] boolValue];
    trashed = [Core string:item[@"deletedDate"]].length > 0;
    self.title = [Core string:item[@"name"]];
    rows = [NSMutableArray array];
    if (folder.length) [self add:@"Folder" value:folder secret:NO];
    NSDictionary *login = [item[@"login"] isKindOfClass:[NSDictionary class]] ? item[@"login"] : nil;
    if (login) {
        [self add:@"User" value:[Core string:login[@"username"]] secret:NO];
        [self add:@"Password" value:[Core string:login[@"password"]] secret:YES];
        NSArray *history = [item[@"passwordHistory"] isKindOfClass:[NSArray class]] ? item[@"passwordHistory"] : @[];
        NSMutableArray *older = [NSMutableArray array];
        for (NSDictionary *h in history) {
            NSString *when = [Core string:h[@"lastUsedDate"]];
            [older addObject:[NSString stringWithFormat:@"%@  %@", when.length >= 10 ? [when substringToIndex:10] : when, [Core string:h[@"password"]]]];
        }
        if (older.count) [self add:[NSString stringWithFormat:@"Older (%lu)", (unsigned long)older.count] value:[older componentsJoinedByString:@"\n"] secret:YES];
        if ([Core string:r[@"code"]].length) {
            Row *c = [Row new];
            c.label = @"Code";
            c.value = [Core string:r[@"code"]];
            c.code = YES;
            c.shown = YES;
            [rows addObject:c];
            left = [r[@"seconds"] integerValue];
        }
        for (NSDictionary *u in [login[@"uris"] isKindOfClass:[NSArray class]] ? login[@"uris"] : @[])
            if ([u isKindOfClass:[NSDictionary class]]) [self add:@"Address" value:[Core string:u[@"uri"]] secret:NO];
        if ([r[@"addressWarning"] isKindOfClass:[NSString class]]) [self add:@"Warning" value:r[@"addressWarning"] secret:NO];
    }
    NSDictionary *card = [item[@"card"] isKindOfClass:[NSDictionary class]] ? item[@"card"] : nil;
    for (NSArray *f in card ? cardFields() : @[]) [self add:f[1] value:[Core string:card[f[0]]] secret:secretKey(f[0])];
    NSDictionary *identity = [item[@"identity"] isKindOfClass:[NSDictionary class]] ? item[@"identity"] : nil;
    for (NSArray *f in identity ? identityFields() : @[]) [self add:f[1] value:[Core string:identity[f[0]]] secret:secretKey(f[0])];
    NSDictionary *ssh = [item[@"sshKey"] isKindOfClass:[NSDictionary class]] ? item[@"sshKey"] : nil;
    if (ssh) {
        [self add:@"Public key" value:[Core string:ssh[@"publicKey"]] secret:NO];
        [self add:@"Private key" value:[Core string:ssh[@"privateKey"]] secret:YES];
        [self add:@"Fingerprint" value:[Core string:ssh[@"keyFingerprint"]] secret:NO];
    }
    [self add:@"Notes" value:[Core string:item[@"notes"]] secret:NO];
    for (NSDictionary *f in [item[@"fields"] isKindOfClass:[NSArray class]] ? item[@"fields"] : @[]) {
        NSInteger type = [f[@"type"] integerValue];
        if (type == 3) continue;   // linked fields point at others
        [self add:[Core string:f[@"name"]] value:type == 2 ? ([f[@"value"] boolValue] ? @"yes" : @"no") : [Core string:f[@"value"]] secret:type == 1];
    }
    actions = trashed ? @[@"Restore", @"Delete forever"] : closed ? @[@"Show its secrets", @"Edit", @"To trash"] : @[@"Edit", @"To trash"];
    [self.tableView reloadData];
    NSString *changed = [Core string:item[@"revisionDate"]];
    [self say:changed.length >= 16 ? [NSString stringWithFormat:@"%@Changed %@ UTC", trashed ? @"In the trash. " : closed ? @"Asks for the master password before its secrets show. " : @"",
                                      [[changed substringToIndex:16] stringByReplacingOccurrencesOfString:@"T" withString:@" "]] : @""
        color:closed || trashed ? [Ui warning] : [Ui secondary]];
    [timer invalidate];
    timer = nil;
    if ([Core string:r[@"code"]].length) timer = [NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(tick) userInfo:nil repeats:YES];
}

- (void)tick
{
    left--;
    if (left <= 0 && !fetching) {
        fetching = YES;
        NSMutableDictionary *args = [NSMutableDictionary dictionaryWithObject:itemId forKey:@"id"];
        if (master) args[@"master"] = master;
        __weak ItemController *weak = self;
        [Core call:@"totp" args:args then:^(NSDictionary *t) {
            ItemController *s = weak;
            if (!s) return;
            s->fetching = NO;
            if (![Core ok:t]) return;
            for (Row *row in s->rows) if (row.code) row.value = [Core string:t[@"code"]];
            s->left = [t[@"seconds"] integerValue];
            [s.tableView reloadData];
        }];
    }
    for (NSUInteger i = 0; i < rows.count; i++)
        if (rows[i].code) [self.tableView reloadRowsAtIndexPaths:@[[NSIndexPath indexPathForRow:(NSInteger)i inSection:0]] withRowAnimation:UITableViewRowAnimationNone];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 2; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return (NSInteger)(section ? actions.count : rows.count); }

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path
{
    UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    c.backgroundColor = [Ui surface];
    if (path.section == 1) {
        c.textLabel.text = actions[(NSUInteger)path.row];
        c.textLabel.textColor = [c.textLabel.text isEqualToString:@"Delete forever"] ? [Ui error] : [Ui focus];
        return c;
    }
    Row *r = rows[(NSUInteger)path.row];
    c.textLabel.text = r.label;
    c.textLabel.textColor = [Ui secondary];
    c.textLabel.font = [Ui small];
    NSString *value = r.secret && !r.shown ? [Ui mask] : r.value;
    if (r.code) value = [NSString stringWithFormat:@"%@   %ld s", r.value.length == 6 ? [NSString stringWithFormat:@"%@ %@", [r.value substringToIndex:3], [r.value substringFromIndex:3]] : r.value, (long)MAX(left, 0)];
    c.detailTextLabel.text = value;
    c.detailTextLabel.textColor = [Ui text];
    c.detailTextLabel.font = r.secret || r.code ? [Ui mono] : [Ui body];
    c.detailTextLabel.numberOfLines = 0;
    if (r.secret) {
        UIButton *eye = [UIButton buttonWithType:UIButtonTypeSystem];
        [eye setTitle:r.shown ? @"Hide" : @"Show" forState:UIControlStateNormal];
        [eye sizeToFit];
        eye.tag = path.row;
        [eye addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
        c.accessoryView = eye;
    }
    return c;
}

- (void)toggle:(UIButton *)eye
{
    Row *r = rows[(NSUInteger)eye.tag];
    r.shown = !r.shown;
    [self.tableView reloadRowsAtIndexPaths:@[[NSIndexPath indexPathForRow:eye.tag inSection:0]] withRowAnimation:UITableViewRowAnimationNone];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path
{
    [tableView deselectRowAtIndexPath:path animated:NO];
    if (path.section == 0) {
        Row *r = rows[(NSUInteger)path.row];
        [Ui copy:r.value secret:r.secret || r.code];
        [self say:[NSString stringWithFormat:@"%@ copied%@", r.label, r.secret || r.code ? @": cleared in 30 s" : @""] color:[Ui success]];
        return;
    }
    NSString *a = actions[(NSUInteger)path.row];
    __weak ItemController *weak = self;
    if ([a isEqualToString:@"Show its secrets"]) [Ui password:self title:@"Master password" then:^(NSString *p) { ItemController *s = weak; s->master = p; [s load:nil]; }];
    else if ([a isEqualToString:@"Edit"]) [self edit];
    else if ([a isEqualToString:@"To trash"] || [a isEqualToString:@"Restore"]) [self act:[a isEqualToString:@"Restore"] ? @"restore" : @"trash"];
    else [Ui ask:self title:@"Delete forever?" message:@"It cannot be brought back, and merging another copy of the vault will not bring it back either."
             yes:@"Delete" then:^{ [weak act:@"purge"]; }];
}

- (void)edit
{
    if (!closed) { [self.navigationController pushViewController:[EditController editing:item folder:folder master:master] animated:NO]; return; }
    __weak ItemController *weak = self;
    [Ui password:self title:@"Master password" then:^(NSString *p) {
        ItemController *s = weak;
        [Core call:@"item" args:@{@"id": s->itemId, @"master": p} then:^(NSDictionary *r) {
            if (![Core ok:r] || [r[@"closed"] boolValue]) { [s say:@"Wrong master password." color:[Ui error]]; return; }
            s->master = p;
            [s.navigationController pushViewController:[EditController editing:r[@"item"] folder:[Core string:r[@"folder"]] master:p] animated:NO];
        }];
    }];
}

- (void)act:(NSString *)cmd
{
    __weak ItemController *weak = self;
    [Core call:cmd args:@{@"id": itemId} then:^(NSDictionary *r) {
        if (![Core ok:r]) { [weak say:[Core error:r] color:[Ui error]]; return; }
        if ([cmd isEqualToString:@"purge"]) [weak.navigationController popViewControllerAnimated:NO];
        else [weak load:[cmd isEqualToString:@"trash"] ? @"Moved to the trash." : @"Restored."];
    }];
}
@end
