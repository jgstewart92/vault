// The vault's key kept in this device's Keychain behind Face ID or Touch ID (the biometrics enrolled now: a new face or
// finger, or none, ends it), never synced off the device. With it the app unlocks without the master password, and the
// AutoFill extension unlocks at all: it has too little memory for the 256 MiB key derivation.
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface Keychain : NSObject
+ (BOOL)hasKey;   /* without asking for Face ID */
+ (nullable NSString *)storeKey:(NSString *)hex;   /* nil, or why it could not be kept */
/** Face ID asked for, off the main thread; the key's hex, or nil and why. */
+ (void)readKey:(NSString *)reason then:(void (^)(NSString *_Nullable hex, NSString *_Nullable why))then;
+ (void)forget;
@end

NS_ASSUME_NONNULL_END
