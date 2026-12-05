#import <UIKit/UIKit.h>

@interface SceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (strong, nonatomic) UIWindow *window;
/** The screen shown, in a navigation stack of its own (nothing animated). */
+ (void)show:(UIViewController *)screen;
/** Where the app stands: no vault, locked, or the list. */
+ (void)route;
@end
