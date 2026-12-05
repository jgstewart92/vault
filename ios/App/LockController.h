#import <UIKit/UIKit.h>

/** Before the list: no vault yet (make one, or open a vault file), making one, or locked (master password, Face ID). */
@interface LockController : UIViewController <UIDocumentPickerDelegate>
+ (instancetype)startScreen;
+ (instancetype)lockScreen;
+ (void)practiced;   // the master password was just typed: the next practice is 14 days on
@end
