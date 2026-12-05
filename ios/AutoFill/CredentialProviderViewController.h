#import <AuthenticationServices/AuthenticationServices.h>

/** Vault in iOS's AutoFill (Settings > General > AutoFill & Passwords > Vault): the logins for the site or app asked
    about, a search of the rest, filled into the form. It unlocks only with the key kept behind Face ID: an extension has
    too little memory for the master password's 256 MiB key derivation. */
@interface CredentialProviderViewController : ASCredentialProviderViewController <UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate>
@end
