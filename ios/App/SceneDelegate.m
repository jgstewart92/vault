// The window lives in a scene (TN3187). When the app leaves the screen a plain cover goes over it, so the app switcher's
// picture shows no password; it comes off when the app is back. iOS has no screenshot block for apps.
#import "SceneDelegate.h"
#import "LockController.h"
#import "ListController.h"
#import "Ui.h"
#import "Core.h"

static __weak UIWindow *main_window;

@implementation SceneDelegate {
    UIView *cover;
}

+ (void)show:(UIViewController *)screen
{
    UINavigationController *n = [[UINavigationController alloc] initWithRootViewController:screen];
    UINavigationBarAppearance *a = [UINavigationBarAppearance new];
    [a configureWithOpaqueBackground];
    a.backgroundColor = [Ui background];
    a.titleTextAttributes = @{NSForegroundColorAttributeName: [Ui heading], NSFontAttributeName: [UIFont boldSystemFontOfSize:17]};
    n.navigationBar.standardAppearance = a;
    n.navigationBar.scrollEdgeAppearance = a;
    n.navigationBar.tintColor = [Ui focus];
    main_window.rootViewController = n;
}

+ (void)route
{
    if (![Core exists]) { [self show:[LockController startScreen]]; return; }
    [Core call:@"status" args:nil then:^(NSDictionary *r) {
        if ([r[@"unlocked"] boolValue]) [self show:[ListController new]];
        else [self show:[LockController lockScreen]];
    }];
}

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    if (![scene isKindOfClass:[UIWindowScene class]]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;   // dark from the first launch
    self.window.backgroundColor = [Ui background];
    self.window.tintColor = [Ui focus];
    main_window = self.window;
    [self.window makeKeyAndVisible];
    [SceneDelegate route];
}

- (void)sceneWillResignActive:(UIScene *)scene
{
    if (cover) return;
    cover = [[UIView alloc] initWithFrame:self.window.bounds];
    cover.backgroundColor = [Ui background];
    cover.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    UILabel *name = [Ui label:@"Vault" font:[Ui title] color:[Ui secondary]];
    name.frame = CGRectMake(0, 0, self.window.bounds.size.width, self.window.bounds.size.height);
    name.textAlignment = NSTextAlignmentCenter;
    name.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [cover addSubview:name];
    [self.window addSubview:cover];
}

- (void)sceneDidBecomeActive:(UIScene *)scene
{
    [cover removeFromSuperview];
    cover = nil;
    // locked meanwhile (15 minutes without a request): the lock screen, whatever was showing
    UIViewController *top = [(UINavigationController *)self.window.rootViewController topViewController];
    if (![top isKindOfClass:[LockController class]] && [Core exists])
        [Core call:@"status" args:nil then:^(NSDictionary *r) { if (![r[@"unlocked"] boolValue]) [SceneDelegate show:[LockController lockScreen]]; }];
}
@end
