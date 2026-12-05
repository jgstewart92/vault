#import <UIKit/UIKit.h>

/** The vault's items: search, a filter, and the menu (new items, generator, files, master password, Face ID, lock). */
@interface ListController : UITableViewController <UISearchResultsUpdating, UIDocumentPickerDelegate>
@property (copy, nonatomic) NSString *note;   // said once, under the title, when the list first shows
@property (nonatomic) BOOL noteWarns;          // the note is a warning (a copy elsewhere is due, a practice skipped)
@property (nonatomic) BOOL offerCopy;          // a vault just made: a copy elsewhere offered as setup's last step
/** A plain-text export left in tmp by a kill while the picker was open: overwritten and removed. */
+ (void)dropLeftExport;
@end
