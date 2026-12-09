#import "EditController.h"
#import "SecureKeyboard.h"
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

static id orNull(NSString *s) { return s.length ? s : [NSNull null]; }

@implementation EditController {
    NSMutableDictionary *item;
    NSString *folder, *master;
    BOOL fresh;
    UIStackView *column;
    NSMutableDictionary<NSString *, UIView *> *inputs;   // UITextField or UITextView by key
    UISwitch *favorite, *again;
    UILabel *status;
}

+ (instancetype)itemOfType:(NSInteger)type
{
    EditController *c = [self new];
    NSMutableDictionary *it = [@{@"type": @(type), @"name": @"", @"favorite": @NO, @"reprompt": @0} mutableCopy];
    if (type == 1) it[@"login"] = [@{@"username": @"", @"password": @"", @"totp": [NSNull null], @"uris": @[]} mutableCopy];
    if (type == 2) it[@"secureNote"] = @{@"type": @0};
    if (type == 3) { NSMutableDictionary *card = [NSMutableDictionary dictionary]; for (NSArray *f in cardFields()) card[f[0]] = [NSNull null]; it[@"card"] = card; }
    if (type == 4) { NSMutableDictionary *ident = [NSMutableDictionary dictionary]; for (NSArray *f in identityFields()) ident[f[0]] = [NSNull null]; it[@"identity"] = ident; }
    c->item = it;
    c->folder = @"";
    c->fresh = YES;
    return c;
}

+ (instancetype)editing:(NSDictionary *)item folder:(NSString *)folder master:(NSString *)master
{
    EditController *c = [self new];
    NSData *copy = [NSJSONSerialization dataWithJSONObject:item options:0 error:nil];   // a deep, mutable copy
    c->item = copy ? [NSJSONSerialization JSONObjectWithData:copy options:NSJSONReadingMutableContainers error:nil] : [item mutableCopy];
    c->folder = folder ?: @"";
    c->master = master;
    return c;
}

- (UIView *)input:(NSString *)key label:(NSString *)label value:(NSString *)value secret:(BOOL)secret lines:(BOOL)lines
{
    [column addArrangedSubview:[Ui label:label font:[Ui small] color:[Ui secondary]]];
    UIView *v;
    if (lines) v = [Ui lines:value];
    else { UITextField *f = [Ui field:label secret:secret]; f.text = value; v = f; }
    [column addArrangedSubview:v];
    inputs[key] = v;
    return v;
}

- (NSString *)text:(NSString *)key
{
    UIView *v = inputs[key];
    NSString *t = [v isKindOfClass:[UITextField class]] ? ((UITextField *)v).text : [v isKindOfClass:[UITextView class]] ? ((UITextView *)v).text : nil;
    return t ?: @"";
}

- (UISwitch *)toggle:(NSString *)label on:(BOOL)on
{
    UIStackView *row = [UIStackView new];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 8;
    UISwitch *s = [UISwitch new];
    s.on = on;
    s.onTintColor = [Ui focus];
    [row addArrangedSubview:[Ui label:label font:[Ui body] color:[Ui text]]];
    [row addArrangedSubview:s];
    [column addArrangedSubview:row];
    return s;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = [Ui background];
    NSArray *kinds = @[@"item", @"login", @"note", @"card", @"identity", @"SSH key"];
    NSInteger type = [item[@"type"] integerValue];
    self.title = fresh ? [@"New " stringByAppendingString:type >= 0 && type < (NSInteger)kinds.count ? kinds[type] : @"item"] : @"Edit";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Save" style:UIBarButtonItemStyleDone target:self action:@selector(save)];
    column = [Ui column];
    [Ui scroll:column in:self.view];
    inputs = [NSMutableDictionary dictionary];
    [self input:@"name" label:@"Name" value:[Core string:item[@"name"]] secret:NO lines:NO];
    NSDictionary *login = [item[@"login"] isKindOfClass:[NSDictionary class]] ? item[@"login"] : nil;
    if (login) {
        [self input:@"user" label:@"User" value:[Core string:login[@"username"]] secret:NO lines:NO];
        // a plain password field: iOS's own strong-password suggestion stays out of the vault's editor (New password is ours)
        UITextField *pw = (UITextField *)[self input:@"password" label:@"Password" value:[Core string:login[@"password"]] secret:YES lines:NO];
        UIStackView *tools = [UIStackView new];
        tools.axis = UILayoutConstraintAxisHorizontal;
        tools.spacing = 8;
        tools.distribution = UIStackViewDistributionFillEqually;
        __weak UITextField *weakField = pw;
        __weak EditController *weak = self;
        [tools addArrangedSubview:[Ui button:@"Show" action:^{ weakField.secureTextEntry = !weakField.secureTextEntry; }]];
        [tools addArrangedSubview:[Ui button:@"New password" action:^{
            [Core call:@"generate" args:nil then:^(NSDictionary *r) {
                if (![Core ok:r]) return;
                weakField.text = [Core string:r[@"password"]];
                [weak say:@"A new password is in the field: Save keeps it, and the old one goes to its history." color:[Ui secondary]];
            }];
        }]];
        [column addArrangedSubview:tools];
        UITextField *totp = (UITextField *)[self input:@"totp" label:@"Authenticator key (base32 or otpauth://)" value:[Core string:login[@"totp"]] secret:NO lines:NO];
        [SecureKeyboard attachTo:totp codeMode:NO doneTitle:@"Done" onDone:nil];
        NSMutableArray *addresses = [NSMutableArray array];
        for (NSDictionary *u in [login[@"uris"] isKindOfClass:[NSArray class]] ? login[@"uris"] : @[]) [addresses addObject:[Core string:u[@"uri"]]];
        UITextView *lines = (UITextView *)[self input:@"uris" label:@"Addresses, one a line" value:[addresses componentsJoinedByString:@"\n"] secret:NO lines:YES];
        lines.keyboardType = UIKeyboardTypeURL;
    }
    NSDictionary *card = [item[@"card"] isKindOfClass:[NSDictionary class]] ? item[@"card"] : nil;
    for (NSArray *f in card ? cardFields() : @[]) [self input:[@"card." stringByAppendingString:f[0]] label:f[1] value:[Core string:card[f[0]]] secret:secretKey(f[0]) lines:NO];
    NSDictionary *identity = [item[@"identity"] isKindOfClass:[NSDictionary class]] ? item[@"identity"] : nil;
    for (NSArray *f in identity ? identityFields() : @[]) [self input:[@"identity." stringByAppendingString:f[0]] label:f[1] value:[Core string:identity[f[0]]] secret:secretKey(f[0]) lines:NO];
    [self input:@"notes" label:@"Notes" value:[Core string:item[@"notes"]] secret:NO lines:YES];
    [self input:@"folder" label:@"Folder (empty: none)" value:folder secret:NO lines:NO];
    favorite = [self toggle:@"Favorite" on:[item[@"favorite"] boolValue]];
    again = [self toggle:@"Ask for the master password again" on:[item[@"reprompt"] integerValue] == 1];
    status = [Ui label:@"" font:[Ui small] color:[Ui secondary]];
    [column addArrangedSubview:status];
}

- (void)say:(NSString *)text color:(UIColor *)color
{
    status.text = text;
    status.textColor = color;
}

/** The addresses as lines: a line that was there keeps its match rule, a new one takes the default. */
- (NSArray *)uris:(NSArray *)old
{
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *line in [[self text:@"uris"] componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *u = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!u.length) continue;
        NSDictionary *kept = nil;
        for (NSDictionary *o in old) if ([[Core string:o[@"uri"]] isEqualToString:u]) kept = o;
        [out addObject:kept ?: @{@"match": [NSNull null], @"uri": u}];
    }
    return out;
}

- (void)save
{
    NSString *name = [[self text:@"name"] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if (!name.length) { [self say:@"Give it a name." color:[Ui error]]; return; }
    item[@"name"] = name;
    item[@"notes"] = orNull([self text:@"notes"]);
    item[@"favorite"] = @(favorite.on);
    item[@"reprompt"] = @(again.on ? 1 : 0);
    NSMutableDictionary *login = [item[@"login"] isKindOfClass:[NSDictionary class]] ? [item[@"login"] mutableCopy] : nil;
    if (login) {
        login[@"username"] = orNull([self text:@"user"]);
        login[@"password"] = orNull([self text:@"password"]);
        login[@"totp"] = orNull([[self text:@"totp"] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]);
        login[@"uris"] = [self uris:[login[@"uris"] isKindOfClass:[NSArray class]] ? login[@"uris"] : @[]];
        item[@"login"] = login;
    }
    for (NSString *part in @[@"card", @"identity"]) {
        NSMutableDictionary *o = [item[part] isKindOfClass:[NSDictionary class]] ? [item[part] mutableCopy] : nil;
        if (!o) continue;
        for (NSArray *f in [part isEqualToString:@"card"] ? cardFields() : identityFields())
            o[f[0]] = orNull([self text:[NSString stringWithFormat:@"%@.%@", part, f[0]]]);
        item[part] = o;
    }
    NSMutableDictionary *args = [@{@"item": item, @"folder": [[self text:@"folder"] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]} mutableCopy];
    if (master) args[@"master"] = master;
    __weak EditController *weak = self;
    [Core call:@"put" args:args then:^(NSDictionary *r) {
        if (![Core ok:r]) { [weak say:[Core error:r] color:[Ui error]]; return; }
        [weak.navigationController popViewControllerAnimated:NO];   // the item (or the list) shows it saved
    }];
}
@end
