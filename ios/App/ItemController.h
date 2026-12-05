#import <UIKit/UIKit.h>

/** One item: a row per field (tap copies, secrets have Show), its code counting down, older passwords; edit, trash. */
@interface ItemController : UITableViewController
+ (instancetype)itemWithId:(NSString *)identifier;
@end
