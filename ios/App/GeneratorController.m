#import "GeneratorController.h"
#import "Ui.h"
#import "Core.h"

@implementation GeneratorController {
    UILabel *made, *bits;
    UITextField *length, *words;
    UISwitch *upper, *lower, *digits, *special, *ambiguous, *phrase, *capitalize, *number;
    UIStackView *column;
}

- (UISwitch *)toggle:(NSString *)label on:(BOOL)on
{
    UIStackView *row = [UIStackView new];
    row.axis = UILayoutConstraintAxisHorizontal;
    UISwitch *s = [UISwitch new];
    s.on = on;
    s.onTintColor = [Ui focus];
    [s addTarget:self action:@selector(make) forControlEvents:UIControlEventValueChanged];
    [row addArrangedSubview:[Ui label:label font:[Ui body] color:[Ui text]]];
    [row addArrangedSubview:s];
    [column addArrangedSubview:row];
    return s;
}

- (UITextField *)number:(NSString *)label value:(NSString *)value
{
    [column addArrangedSubview:[Ui label:label font:[Ui small] color:[Ui secondary]]];
    UITextField *f = [Ui field:label secret:NO];
    f.text = value;
    f.keyboardType = UIKeyboardTypeNumberPad;
    [f addTarget:self action:@selector(make) forControlEvents:UIControlEventEditingChanged];
    [column addArrangedSubview:f];
    return f;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"Password generator";
    self.view.backgroundColor = [Ui background];
    column = [Ui column];
    [Ui scroll:column in:self.view];
    made = [Ui label:@"" font:[Ui mono] color:[Ui text]];
    bits = [Ui label:@"" font:[Ui small] color:[Ui secondary]];
    [column addArrangedSubview:made];
    [column addArrangedSubview:bits];
    __weak GeneratorController *weak = self;
    UIStackView *tools = [UIStackView new];
    tools.axis = UILayoutConstraintAxisHorizontal;
    tools.spacing = 8;
    tools.distribution = UIStackViewDistributionFillEqually;
    [tools addArrangedSubview:[Ui button:@"New" action:^{ [weak make]; }]];
    [tools addArrangedSubview:[Ui button:@"Copy" action:^{
        GeneratorController *s = weak;
        [Ui copy:s->made.text secret:YES];
        s->bits.text = @"Copied: cleared in 30 s";
    }]];
    [column addArrangedSubview:tools];
    length = [self number:@"Length (5 to 128)" value:@"20"];
    upper = [self toggle:@"A-Z" on:YES];
    lower = [self toggle:@"a-z" on:YES];
    digits = [self toggle:@"0-9" on:YES];
    special = [self toggle:@"!@#$%^&*" on:YES];
    ambiguous = [self toggle:@"Leave out look-alikes (I l O 0 1)" on:NO];
    phrase = [self toggle:@"Words instead of characters" on:NO];
    words = [self number:@"Words (3 to 20)" value:@"4"];
    capitalize = [self toggle:@"Capitalize the words" on:YES];
    number = [self toggle:@"Add a digit to the words" on:YES];
    [self make];
}

- (void)make
{
    NSDictionary *args = @{@"length": @(length.text.integerValue ?: 20), @"words": @(phrase.on ? (words.text.integerValue ?: 4) : 0),
                           @"upper": @(upper.on), @"lower": @(lower.on), @"digits": @(digits.on), @"special": @(special.on),
                           @"avoid_ambiguous": @(ambiguous.on), @"capitalize": @(capitalize.on), @"number": @(number.on), @"separator": @"-"};
    __weak GeneratorController *weak = self;
    [Core call:@"generate" args:args then:^(NSDictionary *r) {
        GeneratorController *s = weak;
        if (!s) return;
        if (![Core ok:r]) { s->bits.text = [Core error:r]; return; }
        s->made.text = [Core string:r[@"password"]];
        s->bits.text = [NSString stringWithFormat:@"%@ bits of randomness", r[@"bits"]];
    }];
}
@end
