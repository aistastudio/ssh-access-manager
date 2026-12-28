// Standalone AppKit smoke test. All events target this process's synthetic sheet.
#import <AppKit/AppKit.h>

extern int ssh_preview_sheet_active(void);
extern void ssh_preview_watch_deactivation(void (*blur)(void));
extern void ssh_preview_sheet(void *, const char *, const char *, const char *, const char *, const char *,
                              void *, int (*)(const void *), void (*)(void *, int));

static NSWindow *owner;
static int step;
static BOOL live = YES;
static void blur(void) { live = NO; }
static int alive(const void *ctx) { return live; }
static void next(void);

static void later(double seconds, dispatch_block_t callback) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), callback);
}

static void done(void *ctx, int result) {
    if (ctx != &step || result != (step == 4 || step == 7) || ssh_preview_sheet_active()) {
        fprintf(stderr, "Unexpected response at step %d: %d\n", step, result);
        exit(1);
    }
    fprintf(stderr, "PASS %s\n", (const char *[]){"long details scroll and Return cancels", "Escape cancels",
        "explicit cancellation", "invalidated approval", "explicit approval", "app deactivation",
        "first key cancelled", "first key explicitly approved"}[step]);
    if (++step == 8) exit(0);
    live = YES;
    later(0.3, ^{ [owner makeKeyAndOrderFront:nil]; next(); });
}

static NSButton *button(NSView *view, NSString *title) {
    if ([view isKindOfClass:NSButton.class] && [((NSButton *)view).title isEqual:title])
        return (NSButton *)view;
    for (NSView *child in view.subviews) {
        NSButton *match = button(child, title);
        if (match) return match;
    }
    return nil;
}

static NSScrollView *details_scroll_view(NSView *view) {
    if ([view isKindOfClass:NSScrollView.class] &&
        [((NSScrollView *)view).documentView isKindOfClass:NSTextView.class]) {
        return (NSScrollView *)view;
    }
    for (NSView *child in view.subviews) {
        NSScrollView *match = details_scroll_view(child);
        if (match) return match;
    }
    return nil;
}

static void check_long_details(NSWindow *sheet, NSString *details) {
    NSScrollView *scroll = details_scroll_view(sheet.contentView);
    NSTextView *text = (NSTextView *)scroll.documentView;
    NSButton *cancel = button(sheet.contentView, @"Cancel");
    if (!text || text.isEditable || ![text.string isEqualToString:details] ||
        !scroll.hasVerticalScroller || scroll.hasHorizontalScroller ||
        !cancel || sheet.defaultButtonCell != cancel.cell) {
        fprintf(stderr, "Long details or default button missing\n");
        exit(7);
    }
    if (![sheet makeFirstResponder:text] || sheet.firstResponder != text) {
        fprintf(stderr, "Could not focus the selectable details\n");
        exit(9);
    }
    CGFloat before = NSMinY(text.visibleRect);
    [text scrollRangeToVisible:NSMakeRange(details.length - 1, 1)];
    if (NSMinY(text.visibleRect) <= before) {
        fprintf(stderr, "Could not scroll to the end of long details\n");
        exit(8);
    }
}

static void next(void) {
    int current = step;
    if (!NSApp.active || !owner.isKeyWindow) {
        later(0.1, ^{ next(); });
        return;
    }
    NSString *details = [NSString stringWithFormat:
        @"Host: %@\nSSH port: 4444\nUser: %@\n"
         "Host key fingerprint: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
         "Public key fingerprint to add: SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"
         "Plan hash (SHA-256): 12af12af12af12af12af12af12af12af12af12af12af12af12af12af12af12af\n"
         "Expires: 2026-12-31 06:07:08.123 UTC\n\n"
         "Backup profile: %@\nBackup user: %@\nSign-in method: System SSH agent\n"
         "Backup key fingerprint: SHA256:wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww\n"
         "Checked: 2026-12-31 06:05:01.456 UTC",
        [@"" stringByPaddingToLength:255 withString:@"W" startingAtIndex:0],
        [@"" stringByPaddingToLength:64 withString:@"W" startingAtIndex:0],
        [@"" stringByPaddingToLength:127 withString:@"Р" startingAtIndex:0],
        [@"" stringByPaddingToLength:64 withString:@"B" startingAtIndex:0]];
    const BOOL install = current >= 6;
    ssh_preview_sheet((__bridge void *)owner, install ? "Install this SSH key?" : "Preview fixture",
                      install ? "Create ~/.ssh/authorized_keys (0600) with this key. An existing file will not be replaced." :
                      "This recheck reads authorized_keys and makes no changes.\n\n"
                      "Backup sign-in verified for this plan.\n"
                      "Independent access and rollback are unverified.",
                      details.UTF8String, install ? "Install key" : "Recheck", "Cancel", &step, alive, done);
    later(0.4, ^{
        NSWindow *sheet = owner.attachedSheet;
        if (!sheet || !ssh_preview_sheet_active() || current != step) {
            fprintf(stderr, "Missing sheet for %d (step %d, active %d, live %d)\n", current, step, NSApp.active, live);
            exit(2);
        }
        if (step == 0) check_long_details(sheet, details);
        if (step < 2) {
            if (!sheet.isKeyWindow) exit(5);
            NSString *key = step ? @"\e" : @"\r";
            NSEvent *event = [NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint
                modifierFlags:0 timestamp:NSProcessInfo.processInfo.systemUptime
                windowNumber:sheet.windowNumber context:nil characters:key
                charactersIgnoringModifiers:key isARepeat:NO keyCode:step ? 53 : 36];
            [NSApp sendEvent:event];
        } else if (step == 3) {
            live = NO;
        } else if (step == 5) {
            [NSNotificationCenter.defaultCenter postNotificationName:NSApplicationDidResignActiveNotification
                                                              object:NSApp];
            if (live) exit(6);
        } else {
            NSButton *choice = button(sheet.contentView, step == 2 || step == 6 ? @"Cancel" :
                                      install ? @"Install key" : @"Recheck");
            if (!choice) exit(3);
            if (install && sheet.defaultButtonCell != button(sheet.contentView, @"Cancel").cell) exit(10);
            [choice performClick:nil];
        }
    });
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        ssh_preview_watch_deactivation(blur);
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        owner = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,700,460)
            styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        owner.title = @"SSH Access Manager — disposable preview test";
        [owner center];
        later(0.1, ^{
            [NSApp activateIgnoringOtherApps:YES];
            [owner makeKeyAndOrderFront:nil];
            next();
        });
        later(20, ^{
            fprintf(stderr, "Timed out at step %d (active %d, key owner %d, attached %d)\n",
                    step, NSApp.active, owner.isKeyWindow, owner.attachedSheet != nil);
            exit(4);
        });
        [NSApp run];
    }
}
