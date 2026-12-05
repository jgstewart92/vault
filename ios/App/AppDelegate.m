// The app's delegate only names the scene configuration; the window is SceneDelegate's.
#import "AppDelegate.h"
#import "ListController.h"
#import "SceneDelegate.h"

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options
{
    [ListController dropLeftExport];
    return YES;
}

// The system keyboard only: a keyboard from another app, given Full Access, could keep what is typed here
- (BOOL)application:(UIApplication *)application shouldAllowExtensionPointIdentifier:(UIApplicationExtensionPointIdentifier)identifier
{
    return ![identifier isEqualToString:UIApplicationKeyboardExtensionPointIdentifier];
}

- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)session
                              options:(UISceneConnectionOptions *)options
{
    UISceneConfiguration *configuration = [[UISceneConfiguration alloc] initWithName:@"Default Configuration" sessionRole:session.role];
    configuration.delegateClass = [SceneDelegate class];
    return configuration;
}
@end
