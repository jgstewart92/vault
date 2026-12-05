#import "SelftestController.h"
#import "Core.h"
#import "Ui.h"
#import <sys/utsname.h>

@implementation SelftestController {
    UILabel *head, *status;
    UITextView *body;
    UIButton *copy;
    NSString *report;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = [Ui background];
    self.title = @"Self-test";
    UIStackView *column = [Ui column];
    [Ui scroll:column in:self.view];
    head = [Ui label:@"Running: a few seconds. It copies a sample: what is on the clipboard now is replaced." font:[Ui body]
               color:[Ui text]];
    head.accessibilityIdentifier = @"selftest-head";
    [column addArrangedSubview:head];
    body = [Ui lines:@""];
    body.editable = NO;
    body.font = [Ui mono];
    body.accessibilityIdentifier = @"selftest-report";
    [column addArrangedSubview:body];
    __weak SelftestController *weak = self;
    copy = [Ui button:@"Copy report" action:^{ [weak copyReport]; }];
    copy.enabled = NO;
    [column addArrangedSubview:copy];
    status = [Ui label:@"" font:[Ui small] color:[Ui secondary]];
    status.accessibilityIdentifier = @"selftest-status";
    [column addArrangedSubview:status];
    [self clipboardThen:^(NSDictionary *p1) { [weak runWith:p1]; }];
}

/** P1: a copy kept on this device only, there at once and gone when it expires (1 s here, 30 s for a password). */
- (void)clipboardThen:(void (^)(NSDictionary *p1))then
{
    NSString *sample = [NSString stringWithFormat:@"vault self-test %@", NSUUID.UUID.UUIDString];
    NSDate *start = NSDate.date;
    [Ui copy:sample seconds:1];
    BOOL there = [UIPasteboard.generalPasteboard.string isEqualToString:sample];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1500 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        BOOL gone = ![UIPasteboard.generalPasteboard.string isEqualToString:sample];
        NSString *actual = there && gone ? @"there at once; gone after its time" : !there ? @"the copy did not reach the clipboard"
                                                                                             : @"still there after its time";
        then(@{@"id": @"P1", @"what": @"the clipboard (iPhone): a copy for this device only, gone when it expires",
               @"expected": @"there at once; gone after its time", @"actual": actual, @"pass": (there && gone) ? @YES : @NO,
               @"ms": @((long)(-start.timeIntervalSinceNow * 1000))});
    });
}

- (void)runWith:(NSDictionary *)p1
{
    struct utsname u;
    NSString *machine = uname(&u) ? @"" : [NSString stringWithUTF8String:u.machine];
    NSString *platform = [NSString stringWithFormat:@"%@ %@, %@ (%@)", UIDevice.currentDevice.systemName,
                          UIDevice.currentDevice.systemVersion, UIDevice.currentDevice.model, machine];
    __weak SelftestController *weak = self;
    [Core call:@"selftest" args:@{@"platform": platform, @"extra": @[p1]} then:^(NSDictionary *r) {
        SelftestController *s = weak;
        if (!s) return;
        NSDictionary *t = [r[@"selftest"] isKindOfClass:NSDictionary.class] ? r[@"selftest"] : nil;
        if (![Core ok:r] || !t) {
            s->head.text = [@"The self-test could not run: " stringByAppendingString:[Core error:r]];
            s->head.textColor = [Ui error];
            return;
        }
        long failed = [t[@"failed"] longValue];
        s->head.text = [NSString stringWithFormat:@"Self-test: %ld passed, %ld failed", [t[@"passed"] longValue], failed];
        s->head.textColor = failed ? [Ui error] : [Ui success];
        s->report = [Core string:t[@"report"]];
        s->body.text = s->report;
        s->copy.enabled = YES;
    }];
}

- (void)copyReport
{
    if (!report.length) return;
    [Ui copy:report seconds:0];
    status.text = @"The report is copied: nothing of the vault is in it.";
}
@end
