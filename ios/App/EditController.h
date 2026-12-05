#import <UIKit/UIKit.h>

/** A new item, or one changed: its fields by type, notes, folder, favorite, and whether it asks for the master password. */
@interface EditController : UIViewController
+ (instancetype)itemOfType:(NSInteger)type;
+ (instancetype)editing:(NSDictionary *)item folder:(NSString *)folder master:(NSString *)master;
@end
