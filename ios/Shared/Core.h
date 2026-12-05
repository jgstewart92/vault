// vault's C core (session.c) for the iPhone app and its AutoFill extension: one vault, requests as JSON, one at a time.
// The vault file sits in the App Group container, where the app and the extension both reach it.
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface Core : NSObject
+ (NSURL *)fileURL;
+ (BOOL)exists;
/** The reply to {"cmd": cmd, ...args}; {"ok": false, "error": ...} on any failure. Waits on the vault's own queue:
    never on the main thread for anything that derives a key (unlock, create, passwd, verify, merge: seconds). */
+ (NSDictionary *)call:(NSString *)cmd args:(nullable NSDictionary *)args;
/** The same off the main thread, the reply delivered on it. */
+ (void)call:(NSString *)cmd args:(nullable NSDictionary *)args then:(void (^)(NSDictionary *reply))then;
/** Another manager's export, as its bytes: a report, and whether it went in. A Bitwarden export protected by a file
    password takes it in password (nil: none yet); ask says it is wanted (none given, or a wrong one): ask, then call again. */
+ (void)importData:(NSData *)data password:(nullable NSString *)password then:(void (^)(BOOL ok, BOOL ask, NSString *report))then;
+ (BOOL)ok:(NSDictionary *)reply;
+ (NSString *)error:(NSDictionary *)reply;
+ (NSString *)string:(nullable id)value;   /* NSNull and absence as "" */
@end

NS_ASSUME_NONNULL_END
