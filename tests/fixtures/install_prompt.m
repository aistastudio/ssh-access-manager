// Standalone AppKit test. No SSH, Keychain, global events or real credentials.
#import <AppKit/AppKit.h>
#import <stdatomic.h>

extern int ssh_login_prompt(uintptr_t, const char *, int, int, int, int, char *, size_t,
                            int (*)(const void *), int (*)(const void *), const void *);
extern int ssh_login_sheet_active(void);
static NSWindow *owner;
static atomic_bool live;
static int alive(const void *ctx) { return atomic_load(&live); }

static void later(double seconds, dispatch_block_t callback) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), callback);
}

static NSView *find(NSView *view, Class type, NSString *title) {
    if ([view isKindOfClass:type] && (!title || [((NSButton *)view).title isEqual:title])) return view;
    for (NSView *child in view.subviews) {
        NSView *match = find(child, type, title);
        if (match) return match;
    }
    return nil;
}

static void check(int step) {
    if (!NSApp.active || !owner.isKeyWindow || owner.attachedSheet) {
        later(0.1, ^{ check(step); });
        return;
    }
    atomic_store(&live, true);
    BOOL english = step != 1;
    uintptr_t parent = (uintptr_t)(__bridge void *)owner;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char out[64] = {0};
        int answer = ssh_login_prompt(parent, "tester@example.invalid", step == 1 ? 2 : 1,
                                      0, english, 0, out, sizeof(out), alive, alive, NULL);
        if (answer != (step == 0) || strcmp(out, step == 0 ? "fixture" : "") != 0 ||
            ssh_login_sheet_active()) exit(3);
        fprintf(stderr, "PASS %s\n", (const char *[]){"one-time password", "passphrase cancellation",
                                                       "invalidated login prompt"}[step]);
        if (step == 2) exit(0);
        later(0.35, ^{ check(step + 1); });
    });
    later(0.45, ^{
        NSView *content = owner.attachedSheet.contentView;
        NSSecureTextField *field = (NSSecureTextField *)find(content, NSSecureTextField.class, nil);
        if (!field || !ssh_login_sheet_active() ||
            find(content, NSButton.class, english ? @"Remember for this profile" : @"Запомнить для этого профиля")) exit(4);
        field.stringValue = @"fixture";
        if (step == 2) {
            atomic_store(&live, false);
        } else {
            NSButton *choice = (NSButton *)find(content, NSButton.class, english ? @"Sign in" : @"Отмена");
            if (!choice) exit(5);
            [choice performClick:nil];
        }
    });
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        owner = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,700,460)
            styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        owner.title = @"SSH Access Manager — disposable login test";
        [owner center];
        later(0.1, ^{
            [NSApp activateIgnoringOtherApps:YES];
            [owner makeKeyAndOrderFront:nil];
            check(0);
        });
        later(15, ^{ exit(6); });
        [NSApp run];
    }
}
