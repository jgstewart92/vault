#import "CredentialProviderViewController.h"
#import "Keychain.h"
#import "Ui.h"
#import "Core.h"

@implementation CredentialProviderViewController {
    NSString *address;        // the page or app asked about, as an address session.c matches
    NSArray<NSDictionary *> *rows;
    NSString *key;            // the kept key, read behind Face ID: unlocks, and answers logins that ask again
    UITableView *table;
    UISearchBar *search;
    UILabel *status;
    UIStackView *column;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = [Ui background];
    self.view.tintColor = [Ui focus];
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
}

- (void)clear
{
    for (UIView *v in self.view.subviews) [v removeFromSuperview];
    column = [Ui column];
    [self.view addSubview:column];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [column.topAnchor constraintEqualToAnchor:safe.topAnchor constant:16],
        [column.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],
        [column.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16],
    ]];
    status = [Ui label:@"" font:[Ui small] color:[Ui secondary]];
}

- (void)cancel
{
    [self.extensionContext cancelRequestWithError:[NSError errorWithDomain:ASExtensionErrorDomain code:ASExtensionErrorCodeUserCanceled userInfo:nil]];
}

// ---- what iOS asks ----

- (void)prepareCredentialListForServiceIdentifiers:(NSArray<ASCredentialServiceIdentifier *> *)identifiers
{
    ASCredentialServiceIdentifier *first = identifiers.firstObject;
    if (first.type == ASCredentialServiceIdentifierTypeURL) address = first.identifier;
    else if (first.identifier.length) address = [@"https://" stringByAppendingString:first.identifier];
    [self start];
}

- (void)prepareInterfaceToProvideCredentialForCredentialIdentity:(ASPasswordCredentialIdentity *)identity
{
    // Vault puts no identities in the system's store (no QuickType suggestions): this only comes after a list was shown.
    address = identity.serviceIdentifier.type == ASCredentialServiceIdentifierTypeURL ? identity.serviceIdentifier.identifier
              : [@"https://" stringByAppendingString:identity.serviceIdentifier.identifier ?: @""];
    [self start];
}

- (void)provideCredentialWithoutUserInteractionForIdentity:(ASPasswordCredentialIdentity *)identity
{
    [self.extensionContext cancelRequestWithError:[NSError errorWithDomain:ASExtensionErrorDomain code:ASExtensionErrorCodeUserInteractionRequired userInfo:nil]];
}

- (void)prepareInterfaceForExtensionConfiguration
{
    [self clear];
    [column addArrangedSubview:[Ui label:@"Vault is ready for AutoFill" font:[Ui title] color:[Ui heading]]];
    [column addArrangedSubview:[Ui label:[Keychain hasKey] ? @"Face ID unlock is on: Vault's logins show under the keyboard's Passwords button."
                                                           : @"Open Vault, unlock it, and turn on Face ID unlock in its menu: AutoFill unlocks with it."
                                    font:[Ui body] color:[Ui secondary]]];
    __weak CredentialProviderViewController *weak = self;
    [column addArrangedSubview:[Ui button:@"Done" action:^{ [weak.extensionContext completeExtensionConfigurationRequest]; }]];
}

// ---- unlock, then the list ----

- (void)start
{
    [self clear];
    __weak CredentialProviderViewController *weak = self;
    [column addArrangedSubview:[Ui label:@"Vault" font:[Ui title] color:[Ui heading]]];
    if (![Core exists] || ![Keychain hasKey]) {
        [column addArrangedSubview:[Ui label:@"Open the Vault app, unlock it, and turn on Face ID unlock in its menu. AutoFill unlocks only "
                                              "that way: it has too little memory for the master password's key derivation."
                                        font:[Ui body] color:[Ui secondary]]];
        [column addArrangedSubview:[Ui button:@"Cancel" action:^{ [weak cancel]; }]];
        return;
    }
    [column addArrangedSubview:[Ui button:@"Unlock with Face ID" action:^{ [weak faceID]; }]];
    [column addArrangedSubview:[Ui button:@"Cancel" action:^{ [weak cancel]; }]];
    [column addArrangedSubview:status];
    [self faceID];
}

- (void)faceID
{
    __weak CredentialProviderViewController *weak = self;
    [Keychain readKey:@"Fill a login from Vault" then:^(NSString *hex, NSString *why) {
        CredentialProviderViewController *s = weak;
        if (!s) return;
        if (!hex) { s->status.text = [@"Face ID: " stringByAppendingString:why ?: @"no"]; return; }
        [Core call:@"unlock" args:@{@"key": hex} then:^(NSDictionary *r) {
            if (![Core ok:r]) {
                [Keychain forget];   // the master password changed: the kept key is no use
                s->status.text = @"The master password changed: open Vault, unlock it, and turn Face ID unlock on again.";
                s->status.textColor = [Ui warning];
                return;
            }
            s->key = hex;
            [s list];
        }];
    }];
}

- (void)list
{
    [self clear];
    search = [UISearchBar new];
    search.placeholder = @"Search the vault";
    search.delegate = self;
    search.barStyle = UIBarStyleBlack;
    table = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    table.translatesAutoresizingMaskIntoConstraints = NO;
    table.dataSource = self;
    table.delegate = self;
    table.backgroundColor = [Ui background];
    table.separatorColor = [Ui separator];
    UIStackView *top = [UIStackView new];
    top.axis = UILayoutConstraintAxisHorizontal;
    __weak CredentialProviderViewController *weak = self;
    [top addArrangedSubview:search];
    [top addArrangedSubview:[Ui button:@"Cancel" action:^{ [weak cancel]; }]];
    [column addArrangedSubview:top];
    [column addArrangedSubview:status];
    [self.view addSubview:table];
    [NSLayoutConstraint activateConstraints:@[
        [table.topAnchor constraintEqualToAnchor:column.bottomAnchor constant:8],
        [table.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [table.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [table.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor],
    ]];
    [self find:@""];
}

- (void)find:(NSString *)query
{
    NSString *cmd = query.length || !address.length ? @"search" : @"match";
    NSDictionary *args = query.length || !address.length ? @{@"query": query} : @{@"url": address};
    __weak CredentialProviderViewController *weak = self;
    [Core call:cmd args:args then:^(NSDictionary *r) {
        CredentialProviderViewController *s = weak;
        if (!s) return;
        s->rows = [r[@"items"] isKindOfClass:[NSArray class]] ? r[@"items"] : @[];
        [s->table reloadData];
        NSString *host = [NSURL URLWithString:s->address].host ?: s->address;
        s->status.text = s->rows.count ? @"" : query.length ? @"No login holds every word searched." :
                         [NSString stringWithFormat:@"No login for %@: search above.", host ?: @"this site"];
    }];
}

- (void)searchBar:(UISearchBar *)bar textDidChange:(NSString *)text { [self find:text]; }

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return (NSInteger)rows.count; }

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path
{
    UITableViewCell *c = [tableView dequeueReusableCellWithIdentifier:@"row"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"row"];
    NSDictionary *r = rows[(NSUInteger)path.row];
    c.backgroundColor = [Ui background];
    c.textLabel.text = [Core string:r[@"name"]];
    c.textLabel.textColor = [Ui text];
    NSString *user = [Core string:r[@"username"]];
    c.detailTextLabel.text = [r[@"reprompt"] boolValue] ? [user stringByAppendingString:@" · asks again: Face ID answers"] : user;
    c.detailTextLabel.textColor = [Ui secondary];
    return c;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path
{
    NSDictionary *chosen = rows[(NSUInteger)path.row];
    __weak CredentialProviderViewController *weak = self;
    void (^fill)(NSString *) = ^(NSString *answer) {
        NSMutableDictionary *args = [NSMutableDictionary dictionaryWithObject:[Core string:chosen[@"id"]] forKey:@"id"];
        if (answer) args[@"key"] = answer;
        [Core call:@"fill" args:args then:^(NSDictionary *r) {
            CredentialProviderViewController *s = weak;
            if (![Core ok:r]) { s->status.text = [Core error:r]; return; }
            ASPasswordCredential *c = [ASPasswordCredential credentialWithUser:[Core string:r[@"username"]] password:[Core string:r[@"password"]]];
            [s.extensionContext completeRequestWithSelectedCredential:c completionHandler:nil];
        }];
    };
    if (![chosen[@"reprompt"] boolValue]) { fill(nil); return; }
    // asks again: Face ID once more, its key standing in for the master password (no key derivation here)
    [Keychain readKey:@"This login asks again" then:^(NSString *hex, NSString *why) {
        if (hex) fill(hex);
        else { CredentialProviderViewController *s = weak; s->status.text = [@"Face ID: " stringByAppendingString:why ?: @"no"]; }
    }];
}
@end
