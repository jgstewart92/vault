#import "SecureKeyboard.h"
#import "Ui.h"
#import <Security/Security.h>
#import <stdlib.h>

static NSString *const PREF_KEY = @"vaultSecureKeyboard";
static const CGFloat KEYBOARD_HEIGHT = 278.0;
static const CGFloat SWITCH_BAR_HEIGHT = 40.0;

typedef NS_ENUM(NSInteger, VKMode) {
    VKModeQwerty = 0,
    VKModeSymbols = 1,
    VKModeCrockford = 2,
};

typedef NS_ENUM(NSInteger, VKShift) {
    VKShiftOff = 0,
    VKShiftOnce = 1,
    VKShiftCaps = 2,
};

static NSArray<NSString *> *baseDigits(void) { return @[@"1", @"2", @"3", @"4", @"5", @"6", @"7", @"8", @"9", @"0"]; }
static NSArray<NSString *> *baseLetters(void)
{
    return @[@"q", @"w", @"e", @"r", @"t", @"y", @"u", @"i", @"o", @"p",
             @"a", @"s", @"d", @"f", @"g", @"h", @"j", @"k", @"l",
             @"z", @"x", @"c", @"v", @"b", @"n", @"m"];
}
static NSArray<NSString *> *baseSymbols(void)
{
    return @[@"!", @"@", @"#", @"$", @"%", @"^", @"&", @"*", @"(", @")",
             @"-", @"_", @"=", @"+", @"[", @"]", @"{", @"}", @"\\", @"|",
             @";", @":", @"'", @"\"", @",", @".", @"<", @">",
             @"/", @"?", @"`", @"~"];
}
static NSArray<NSString *> *baseCrockDigits(void) { return @[@"0", @"1", @"2", @"3", @"4", @"5", @"6", @"7", @"8", @"9"]; }
static NSArray<NSString *> *baseCrockLetters(void)
{
    return @[@"A", @"B", @"C", @"D", @"E", @"F", @"G", @"H",
             @"J", @"K", @"M", @"N", @"P", @"Q", @"R", @"S",
             @"T", @"V", @"W", @"X", @"Y", @"Z"];
}

static void shuffleMutable(NSMutableArray<NSString *> *a)
{
    for (NSUInteger i = a.count; i > 1; i--) {
        uint32_t bound = (uint32_t)i;
        uint32_t limit = UINT32_MAX - (UINT32_MAX % bound);
        uint32_t r = 0;
        do {
            if (SecRandomCopyBytes(kSecRandomDefault, sizeof(r), &r) != errSecSuccess) r = arc4random();
        } while (r >= limit);
        [a exchangeObjectAtIndex:i - 1 withObjectAtIndex:(NSUInteger)(r % bound)];
    }
}

static UIButton *makeKeyButton(NSString *title, UIFont *font, BOOL accent, NSString *aid, void (^tap)(void))
{
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:accent ? [Ui focus] : [Ui text] forState:UIControlStateNormal];
    [b setTitleColor:[Ui heading] forState:UIControlStateHighlighted];
    b.titleLabel.font = font;
    b.titleLabel.adjustsFontSizeToFitWidth = YES;
    b.titleLabel.minimumScaleFactor = 0.7;
    b.backgroundColor = [Ui surface];
    b.layer.borderColor = (accent ? [Ui focus] : [Ui boundary]).CGColor;
    b.layer.borderWidth = 1.0;
    b.layer.cornerRadius = 5.0;
    b.accessibilityIdentifier = aid;
    [b addAction:[UIAction actionWithHandler:^(UIAction *a) { tap(); }] forControlEvents:UIControlEventTouchUpInside];
    return b;
}

/** Compact accessory bar shown above the system keyboard so switching back to Vault's keyboard takes one tap. */
@interface VaultKeyboardSwitchBar : UIInputView
@property (nonatomic, weak) UITextField *field;
@property (nonatomic) BOOL codeMode;
@property (nonatomic, copy, nullable) NSString *doneTitle;
@property (nonatomic, copy, nullable) void (^onDone)(void);
@end

@implementation VaultKeyboardSwitchBar

- (instancetype)initForField:(UITextField *)field codeMode:(BOOL)codeMode doneTitle:(nullable NSString *)doneTitle onDone:(nullable void (^)(void))onDone
{
    self = [super initWithFrame:CGRectMake(0, 0, 320, SWITCH_BAR_HEIGHT) inputViewStyle:UIInputViewStyleKeyboard];
    if (!self) return nil;
    _field = field;
    _codeMode = codeMode;
    _doneTitle = [doneTitle copy];
    _onDone = [onDone copy];
    self.allowsSelfSizing = YES;
    self.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.backgroundColor = [Ui background];

    UIView *sep = [UIView new];
    sep.translatesAutoresizingMaskIntoConstraints = NO;
    sep.backgroundColor = [Ui separator];
    [self addSubview:sep];

    UILabel *label = [Ui label:@"○ System keyboard" font:[Ui small] color:[Ui secondary]];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.numberOfLines = 1;
    [label setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    [label setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];

    __weak VaultKeyboardSwitchBar *weak = self;
    UIButton *useVault = makeKeyButton(@"Use Vault keyboard", [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold], YES, @"vk-switch-vault", ^{
        VaultKeyboardSwitchBar *s = weak;
        if (!s || !s.field) return;
        UITextField *f = s.field;
        BOOL cm = s.codeMode;
        NSString *dt = s.doneTitle;
        void (^od)(void) = s.onDone;
        [SecureKeyboard setEnabled:YES];
        [SecureKeyboard attachTo:f codeMode:cm doneTitle:dt onDone:od];
        [f reloadInputViews];
    });
    [useVault.widthAnchor constraintGreaterThanOrEqualToConstant:148].active = YES;
    [useVault.heightAnchor constraintEqualToConstant:28].active = YES;

    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[label, useVault]];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.axis = UILayoutConstraintAxisHorizontal;
    row.alignment = UIStackViewAlignmentCenter;
    row.spacing = 8;
    [self addSubview:row];

    UILayoutGuide *safe = self.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [sep.topAnchor constraintEqualToAnchor:self.topAnchor],
        [sep.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [sep.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [sep.heightAnchor constraintEqualToConstant:1],
        [row.topAnchor constraintEqualToAnchor:sep.bottomAnchor constant:4],
        [row.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-4],
        [row.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:10],
        [row.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-10],
    ]];
    return self;
}

- (CGSize)intrinsicContentSize { return CGSizeMake(UIViewNoIntrinsicMetric, SWITCH_BAR_HEIGHT); }

@end

@implementation SecureKeyboard {
    __weak UITextField *field;
    BOOL codeMode;
    NSString *doneTitle;
    void (^onDone)(void);
    VKMode mode;
    VKShift shift;
    BOOL shuffled;
    NSMutableArray<NSString *> *digits;
    NSMutableArray<NSString *> *letters;
    NSMutableArray<NSString *> *symbols;
    NSMutableArray<NSString *> *crockDigits;
    NSMutableArray<NSString *> *crockLetters;
    UIStackView *rootStack;
    UILabel *badge;
    UIButton *shuffleBtn;
    UIStackView *grid;
}

+ (BOOL)enabled
{
    id v = [NSUserDefaults.standardUserDefaults objectForKey:PREF_KEY];
    return v == nil ? YES : [v boolValue];
}

+ (void)setEnabled:(BOOL)on
{
    [NSUserDefaults.standardUserDefaults setBool:on forKey:PREF_KEY];
}

+ (void)attachTo:(UITextField *)field codeMode:(BOOL)codeMode doneTitle:(nullable NSString *)doneTitle onDone:(nullable void (^)(void))onDone
{
    field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    field.autocorrectionType = UITextAutocorrectionTypeNo;
    field.spellCheckingType = UITextSpellCheckingTypeNo;
    field.smartQuotesType = UITextSmartQuotesTypeNo;
    field.smartDashesType = UITextSmartDashesTypeNo;
    field.smartInsertDeleteType = UITextSmartInsertDeleteTypeNo;
    field.inputAssistantItem.leadingBarButtonGroups = @[];
    field.inputAssistantItem.trailingBarButtonGroups = @[];

    if ([self enabled]) {
        SecureKeyboard *kb = [[SecureKeyboard alloc] initForField:field codeMode:codeMode doneTitle:doneTitle onDone:onDone];
        field.inputView = kb;
        field.inputAccessoryView = nil;
    } else {
        field.inputView = nil;
        field.inputAccessoryView = [[VaultKeyboardSwitchBar alloc] initForField:field codeMode:codeMode doneTitle:doneTitle onDone:onDone];
    }
}

- (instancetype)initForField:(UITextField *)target codeMode:(BOOL)isCode doneTitle:(nullable NSString *)done onDone:(nullable void (^)(void))cb
{
    self = [super initWithFrame:CGRectMake(0, 0, 320, KEYBOARD_HEIGHT) inputViewStyle:UIInputViewStyleKeyboard];
    if (!self) return nil;
    field = target;
    codeMode = isCode;
    doneTitle = [done copy];
    onDone = [cb copy];
    mode = isCode ? VKModeCrockford : VKModeQwerty;
    shift = VKShiftOff;
    shuffled = NO;
    [self resetOrder:NO];

    self.allowsSelfSizing = YES;
    self.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.backgroundColor = [Ui background];

    UIView *sep = [UIView new];
    sep.translatesAutoresizingMaskIntoConstraints = NO;
    sep.backgroundColor = [Ui separator];
    [self addSubview:sep];

    rootStack = [UIStackView new];
    rootStack.translatesAutoresizingMaskIntoConstraints = NO;
    rootStack.axis = UILayoutConstraintAxisVertical;
    rootStack.spacing = 4;
    [self addSubview:rootStack];

    badge = [Ui label:@"" font:[Ui small] color:[Ui success]];
    badge.numberOfLines = 1;
    badge.lineBreakMode = NSLineBreakByTruncatingTail;
    [badge setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    [badge setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];

    __weak SecureKeyboard *weak = self;
    UIFont *miniFont = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    shuffleBtn = makeKeyButton(@"Shuffle", miniFont, NO, @"vk-shuffle", ^{
        SecureKeyboard *s = weak;
        if (!s) return;
        s->shuffled = !s->shuffled;
        [s resetOrder:s->shuffled];
        [s rebuild];
    });
    [shuffleBtn.widthAnchor constraintGreaterThanOrEqualToConstant:64].active = YES;
    [shuffleBtn.heightAnchor constraintEqualToConstant:28].active = YES;

    UIButton *sysBtn = makeKeyButton(@"System", miniFont, NO, @"vk-switch-system", ^{
        SecureKeyboard *s = weak;
        if (!s || !s->field) return;
        UITextField *f = s->field;
        BOOL cm = s->codeMode;
        NSString *dt = s->doneTitle;
        void (^od)(void) = s->onDone;
        [SecureKeyboard setEnabled:NO];
        [SecureKeyboard attachTo:f codeMode:cm doneTitle:dt onDone:od];
        [f reloadInputViews];
    });
    [sysBtn.widthAnchor constraintGreaterThanOrEqualToConstant:66].active = YES;
    [sysBtn.heightAnchor constraintEqualToConstant:28].active = YES;

    UIStackView *header = [[UIStackView alloc] initWithArrangedSubviews:@[badge, shuffleBtn, sysBtn]];
    header.axis = UILayoutConstraintAxisHorizontal;
    header.alignment = UIStackViewAlignmentCenter;
    header.spacing = 6;
    [header.heightAnchor constraintEqualToConstant:30].active = YES;
    [rootStack addArrangedSubview:header];

    grid = [UIStackView new];
    grid.axis = UILayoutConstraintAxisVertical;
    grid.spacing = 4;
    grid.distribution = UIStackViewDistributionFillEqually;
    [rootStack addArrangedSubview:grid];

    UILayoutGuide *safe = self.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [sep.topAnchor constraintEqualToAnchor:self.topAnchor],
        [sep.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [sep.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [sep.heightAnchor constraintEqualToConstant:1],
        [rootStack.topAnchor constraintEqualToAnchor:sep.bottomAnchor constant:4],
        [rootStack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:4],
        [rootStack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-4],
        [rootStack.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-4],
    ]];

    [self rebuild];
    return self;
}

- (CGSize)intrinsicContentSize { return CGSizeMake(UIViewNoIntrinsicMetric, KEYBOARD_HEIGHT); }

- (void)resetOrder:(BOOL)doShuffle
{
    digits = [baseDigits() mutableCopy];
    letters = [baseLetters() mutableCopy];
    symbols = [baseSymbols() mutableCopy];
    crockDigits = [baseCrockDigits() mutableCopy];
    crockLetters = [baseCrockLetters() mutableCopy];
    if (doShuffle) {
        shuffleMutable(digits);
        shuffleMutable(letters);
        shuffleMutable(symbols);
        shuffleMutable(crockDigits);
        shuffleMutable(crockLetters);
    }
}

- (NSArray<NSArray<NSString *> *> *)currentRows
{
    if (mode == VKModeCrockford) {
        return @[
            [crockDigits subarrayWithRange:NSMakeRange(0, 10)],
            [crockLetters subarrayWithRange:NSMakeRange(0, 8)],
            [crockLetters subarrayWithRange:NSMakeRange(8, 8)],
            [crockLetters subarrayWithRange:NSMakeRange(16, 6)],
        ];
    }
    if (mode == VKModeSymbols) {
        return @[
            [symbols subarrayWithRange:NSMakeRange(0, 10)],
            [symbols subarrayWithRange:NSMakeRange(10, 10)],
            [symbols subarrayWithRange:NSMakeRange(20, 8)],
            [symbols subarrayWithRange:NSMakeRange(28, 4)],
        ];
    }
    BOOL upper = shift != VKShiftOff;
    NSMutableArray<NSString *> *src = [NSMutableArray arrayWithCapacity:letters.count];
    for (NSString *ch in letters) [src addObject:upper ? ch.uppercaseString : ch];
    return @[
        [digits subarrayWithRange:NSMakeRange(0, 10)],
        [src subarrayWithRange:NSMakeRange(0, 10)],
        [src subarrayWithRange:NSMakeRange(10, 9)],
        [src subarrayWithRange:NSMakeRange(19, 7)],
    ];
}

- (void)insertChar:(NSString *)ch
{
    UITextField *f = field;
    if (!f) return;
    [f insertText:ch];
    if (mode == VKModeQwerty && shift == VKShiftOnce) {
        shift = VKShiftOff;
        [self rebuild];
    }
}

- (void)backspace
{
    UITextField *f = field;
    if (!f) return;
    [f deleteBackward];
}

- (void)clearField
{
    UITextField *f = field;
    if (!f) return;
    f.text = @"";
    [f sendActionsForControlEvents:UIControlEventEditingChanged];
}

- (UIStackView *)charRow:(NSArray<NSString *> *)chars
{
    UIStackView *row = [UIStackView new];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 3;
    row.distribution = UIStackViewDistributionFillEqually;
    UIFont *font = [UIFont monospacedSystemFontOfSize:17 weight:UIFontWeightRegular];
    __weak SecureKeyboard *weak = self;
    for (NSString *ch in chars) {
        NSString *aid = [@"vk-key-" stringByAppendingString:ch];
        [row addArrangedSubview:makeKeyButton(ch, font, NO, aid, ^{ [weak insertChar:ch]; })];
    }
    return row;
}

- (void)rebuild
{
    for (UIView *v in grid.arrangedSubviews) {
        [grid removeArrangedSubview:v];
        [v removeFromSuperview];
    }
    badge.text = mode == VKModeCrockford ? @"● Vault keyboard (code)"
        : shuffled ? @"● Vault keyboard (shuffled)" : @"● Vault keyboard";
    [shuffleBtn setTitleColor:shuffled ? [Ui focus] : [Ui text] forState:UIControlStateNormal];
    shuffleBtn.layer.borderColor = (shuffled ? [Ui focus] : [Ui boundary]).CGColor;

    NSArray<NSArray<NSString *> *> *rows = [self currentRows];
    for (NSUInteger i = 0; i < 3; i++) [grid addArrangedSubview:[self charRow:rows[i]]];

    // Row 3: mode-left + chars + Del
    __weak SecureKeyboard *weak = self;
    UIFont *charFont = [UIFont monospacedSystemFontOfSize:17 weight:UIFontWeightRegular];
    UIFont *actFont = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    UIStackView *r3 = [UIStackView new];
    r3.axis = UILayoutConstraintAxisHorizontal;
    r3.spacing = 3;
    r3.distribution = UIStackViewDistributionFill;
    UIButton *leftBtn;
    if (mode == VKModeQwerty) {
        NSString *sl = shift == VKShiftCaps ? @"CAPS" : shift == VKShiftOnce ? @"SHFT" : @"shft";
        leftBtn = makeKeyButton(sl, actFont, shift != VKShiftOff, @"vk-shift", ^{
            SecureKeyboard *s = weak;
            if (!s) return;
            s->shift = (VKShift)((s->shift + 1) % 3);
            [s rebuild];
        });
    } else if (mode == VKModeSymbols) {
        leftBtn = makeKeyButton(@"ABC", actFont, NO, @"vk-abc", ^{
            SecureKeyboard *s = weak;
            if (!s) return;
            s->mode = VKModeQwerty;
            [s rebuild];
        });
    } else {
        leftBtn = makeKeyButton(@"-", charFont, NO, @"vk-key--", ^{ [weak insertChar:@"-"]; });
    }
    [leftBtn.widthAnchor constraintEqualToConstant:48].active = YES;
    [r3 addArrangedSubview:leftBtn];

    UIStackView *r3Mid = [self charRow:rows[3]];
    [r3 addArrangedSubview:r3Mid];

    UIButton *delBtn = makeKeyButton(@"Del", actFont, NO, @"vk-del", ^{ [weak backspace]; });
    [delBtn.widthAnchor constraintEqualToConstant:48].active = YES;
    [r3 addArrangedSubview:delBtn];
    [grid addArrangedSubview:r3];

    // Row 4: mode switch, Clear, Space, Done
    UIStackView *r4 = [UIStackView new];
    r4.axis = UILayoutConstraintAxisHorizontal;
    r4.spacing = 4;
    r4.distribution = UIStackViewDistributionFill;

    UIButton *modeBtn;
    if (mode == VKModeCrockford) {
        modeBtn = makeKeyButton(@"ABC", actFont, NO, @"vk-mode", ^{
            SecureKeyboard *s = weak;
            if (!s) return;
            s->mode = VKModeQwerty;
            [s rebuild];
        });
    } else if (codeMode) {
        modeBtn = makeKeyButton(@"CODE", actFont, NO, @"vk-mode", ^{
            SecureKeyboard *s = weak;
            if (!s) return;
            s->mode = VKModeCrockford;
            s->shift = VKShiftOff;
            [s rebuild];
        });
    } else {
        NSString *ml = mode == VKModeSymbols ? @"ABC" : @"?123";
        modeBtn = makeKeyButton(ml, actFont, mode == VKModeSymbols, @"vk-mode", ^{
            SecureKeyboard *s = weak;
            if (!s) return;
            s->mode = s->mode == VKModeSymbols ? VKModeQwerty : VKModeSymbols;
            s->shift = VKShiftOff;
            [s rebuild];
        });
    }
    [modeBtn.widthAnchor constraintEqualToConstant:58].active = YES;

    UIButton *clearBtn = makeKeyButton(@"Clear", actFont, NO, @"vk-clear", ^{ [weak clearField]; });
    [clearBtn.widthAnchor constraintEqualToConstant:56].active = YES;

    UIButton *spaceBtn = makeKeyButton(@"Space", actFont, NO, @"vk-space", ^{ [weak insertChar:@" "]; });
    [spaceBtn setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];

    NSString *dt = doneTitle.length ? doneTitle : @"Done";
    UIButton *doneBtn = makeKeyButton(dt, actFont, YES, @"vk-done", ^{
        SecureKeyboard *s = weak;
        if (!s) return;
        if (s->onDone) s->onDone();
        else [s->field resignFirstResponder];
    });
    [doneBtn.widthAnchor constraintEqualToConstant:72].active = YES;

    [r4 addArrangedSubview:modeBtn];
    [r4 addArrangedSubview:clearBtn];
    [r4 addArrangedSubview:spaceBtn];
    [r4 addArrangedSubview:doneBtn];
    [grid addArrangedSubview:r4];
}

@end
