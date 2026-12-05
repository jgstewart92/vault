// The palette (dark, no decoration, no animation) and the few views every screen uses.
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface Ui : NSObject
+ (UIColor *)background;
+ (UIColor *)surface;
+ (UIColor *)separator;
+ (UIColor *)boundary;
+ (UIColor *)text;
+ (UIColor *)secondary;
+ (UIColor *)heading;   // a screen's title
+ (UIColor *)focus;
+ (UIColor *)success;
+ (UIColor *)warning;
+ (UIColor *)error;
+ (UIFont *)body;
+ (UIFont *)small;
+ (UIFont *)title;
+ (UIFont *)mono;
+ (NSString *)mask;

+ (UILabel *)label:(NSString *)text font:(UIFont *)font color:(UIColor *)color;
+ (UIButton *)button:(NSString *)title action:(void (^)(void))action;
+ (UITextField *)field:(NSString *)placeholder secret:(BOOL)secret;
+ (UITextView *)lines:(NSString *)text;
+ (UIStackView *)column;
+ (UIScrollView *)scroll:(UIStackView *)column in:(UIView *)view;

/** A copy only this device holds (no Universal Clipboard), gone from the pasteboard after 30 s. */
+ (void)copy:(NSString *)value secret:(BOOL)secret;
/** The same, gone after seconds (0: kept): the self-test checks the expiry with 1 s. */
+ (void)copy:(NSString *)value seconds:(NSTimeInterval)seconds;
+ (void)tell:(UIViewController *)host title:(NSString *)title message:(nullable NSString *)message;
+ (void)ask:(UIViewController *)host title:(NSString *)title message:(nullable NSString *)message yes:(NSString *)yes then:(void (^)(void))then;
+ (void)password:(UIViewController *)host title:(NSString *)title then:(void (^)(NSString *password))then;
@end

NS_ASSUME_NONNULL_END
