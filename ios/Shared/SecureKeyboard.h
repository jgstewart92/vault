// Built-in in-app secure keyboard for Vault's secret fields on iPhone, iPad and Mac:
// attaches via UITextField.inputView so no system or third-party keyboard extension sees what is typed,
// with a 1-tap toggle to switch back and forth with the system default keyboard.
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface SecureKeyboard : UIInputView
/** Default YES on iPhone/iPad; stored in NSUserDefaults under "vaultSecureKeyboard". */
+ (BOOL)enabled;
+ (void)setEnabled:(BOOL)on;

/** Attach Vault's secure keyboard (or system default + compact 1-tap switch bar) to a secret text field.
 *  codeMode: YES starts in Crockford Base32 (for recovery codes); NO starts in QWERTY + number row. */
+ (void)attachTo:(UITextField *)field codeMode:(BOOL)codeMode doneTitle:(nullable NSString *)doneTitle onDone:(nullable void (^)(void))onDone;
@end

NS_ASSUME_NONNULL_END
