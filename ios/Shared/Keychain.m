#import "Keychain.h"
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

static NSString *const SERVICE = @"org.jste.vault", *const ACCOUNT = @"vault key";

@implementation Keychain

+ (NSMutableDictionary *)query
{
    // No access group named: items go to the first keychain-access-groups entry, the one the app and the extension share.
    return [@{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService: SERVICE,
              (__bridge id)kSecAttrAccount: ACCOUNT} mutableCopy];
}

+ (BOOL)hasKey
{
    NSMutableDictionary *q = [self query];
    LAContext *quiet = [LAContext new];
    quiet.interactionNotAllowed = YES;
    q[(__bridge id)kSecUseAuthenticationContext] = quiet;
    OSStatus s = SecItemCopyMatching((__bridge CFDictionaryRef)q, NULL);
    return s == errSecSuccess || s == errSecInteractionNotAllowed;
}

+ (NSString *)storeKey:(NSString *)hex
{
    [self forget];
    CFErrorRef cf = NULL;
    SecAccessControlRef access = SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                                 kSecAccessControlBiometryCurrentSet, &cf);
    if (!access) {
        NSString *why = cf ? [(__bridge NSError *)cf localizedDescription] : @"no access control";
        if (cf) CFRelease(cf);
        return why;
    }
    NSMutableDictionary *q = [self query];
    q[(__bridge id)kSecValueData] = [hex dataUsingEncoding:NSUTF8StringEncoding];
    q[(__bridge id)kSecAttrAccessControl] = (__bridge_transfer id)access;
    OSStatus s = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    if (s == errSecSuccess) return nil;
    return [NSString stringWithFormat:@"the Keychain refused it (%d): Face ID or Touch ID and a passcode must be set up", (int)s];
}

+ (void)readKey:(NSString *)reason then:(void (^)(NSString *hex, NSString *why))then
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableDictionary *q = [self query];
        LAContext *context = [LAContext new];
        context.localizedReason = reason;
        q[(__bridge id)kSecUseAuthenticationContext] = context;
        q[(__bridge id)kSecReturnData] = @YES;
        q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
        CFTypeRef found = NULL;
        OSStatus s = SecItemCopyMatching((__bridge CFDictionaryRef)q, &found);
        NSData *data = s == errSecSuccess ? (__bridge_transfer NSData *)found : nil;
        NSString *hex = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        NSString *why = hex ? nil : s == errSecItemNotFound ? @"no key kept (a new face or finger ends it)" :
                        s == errSecUserCanceled ? @"cancelled" : [NSString stringWithFormat:@"the Keychain said %d", (int)s];
        dispatch_async(dispatch_get_main_queue(), ^{ then(hex, why); });
    });
}

+ (void)forget
{
    SecItemDelete((__bridge CFDictionaryRef)[self query]);
}
@end
