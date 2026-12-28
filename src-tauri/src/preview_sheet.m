#import <AppKit/AppKit.h>
#import <stdatomic.h>

static atomic_bool presenting;
static void (*on_deactivated)(void);

int ssh_preview_sheet_active(void) { return atomic_load(&presenting); }

void ssh_preview_watch_deactivation(void (*blur)(void)) {
    on_deactivated = blur;
    [NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidResignActiveNotification
        object:NSApp queue:nil usingBlock:^(NSNotification *note) {
            (void)note;
            if (atomic_load(&presenting)) on_deactivated();
        }];
}

static NSScrollView *details_view(NSWindow *owner, NSString *details) {
    NSRect screen = (owner.screen ?: NSScreen.mainScreen).visibleFrame;
    NSRect frame = NSMakeRect(0, 0, MIN(500, NSWidth(screen) * 0.65),
                              MIN(288, NSHeight(screen) * 0.40));
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:frame];
    scroll.borderType = NSBezelBorder;
    scroll.hasVerticalScroller = YES;
    scroll.autohidesScrollers = YES;

    NSSize area = scroll.contentSize;
    NSTextView *text = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, area.width, area.height)];
    text.editable = NO;
    text.selectable = YES;
    text.richText = NO;
    text.automaticLinkDetectionEnabled = NO;
    text.verticallyResizable = YES;
    text.horizontallyResizable = NO;
    text.autoresizingMask = NSViewWidthSizable;
    text.minSize = NSMakeSize(0, area.height);
    text.maxSize = NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX);
    text.textContainerInset = NSMakeSize(7, 7);
    text.textContainer.containerSize = NSMakeSize(area.width, CGFLOAT_MAX);
    text.textContainer.widthTracksTextView = YES;
    text.textContainer.heightTracksTextView = NO;
    text.string = details;
    text.font = [NSFont systemFontOfSize:NSFont.smallSystemFontSize];
    scroll.documentView = text;
    [text scrollRangeToVisible:NSMakeRange(0, 0)];
    return scroll;
}

// AppKit owns the sheet and runs its completion on the main thread. The Rust
// context stays valid until done, and its alive callback only reads an atomic.
void ssh_preview_sheet(void *parent, const char *title, const char *summary, const char *details,
                       const char *recheck, const char *cancel, void *context,
                       int (*alive)(const void *), void (*done)(void *, int)) {
    @autoreleasepool {
        if (![NSThread isMainThread]) { done(context, -1); return; }
        if (!alive(context)) { done(context, 0); return; }
        NSWindow *owner = (__bridge NSWindow *)parent;
        if (!NSApp.active || !owner.isKeyWindow || owner.attachedSheet || atomic_load(&presenting)) {
            done(context, -1);
            return;
        }

        NSAlert *alert = [NSAlert new];
        alert.messageText = [NSString stringWithUTF8String:title];
        alert.informativeText = [NSString stringWithUTF8String:summary];
        alert.accessoryView = details_view(owner, [NSString stringWithUTF8String:details]);
        NSButton *cancelButton = [alert addButtonWithTitle:[NSString stringWithUTF8String:cancel]];
        NSButton *recheckButton = [alert addButtonWithTitle:[NSString stringWithUTF8String:recheck]];
        cancelButton.keyEquivalent = @"\r";
        recheckButton.keyEquivalent = @"";
        alert.window.defaultButtonCell = cancelButton.cell;
        NSWindow *sheet = alert.window;
        sheet.initialFirstResponder = cancelButton;
        // The selectable details view can consume Return even when Cancel
        // is the default. Keep both cancellation shortcuts scoped to this sheet.
        id escapeMonitor = [NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskKeyDown
            handler:^NSEvent *(NSEvent *event) {
                NSString *key = event.charactersIgnoringModifiers;
                if (event.window == sheet && ([key isEqualToString:@"\e"] ||
                    [key isEqualToString:@"\r"] || [key isEqualToString:@"\x03"])) {
                    [owner endSheet:sheet returnCode:NSModalResponseCancel];
                    return nil;
                }
                return event;
            }];
        __block NSTimer *timer;
        atomic_store(&presenting, true);
        [alert beginSheetModalForWindow:owner completionHandler:^(NSModalResponse result) {
            [NSEvent removeMonitor:escapeMonitor];
            [timer invalidate];
            timer = nil;
            if (!NSApp.active && on_deactivated) on_deactivated();
            atomic_store(&presenting, false);
            done(context, result == NSAlertSecondButtonReturn && alive(context));
        }];
        if (atomic_load(&presenting)) {
            timer = [NSTimer timerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *tick) {
                if (!alive(context) || !owner.isVisible) {
                    [tick invalidate];
                    [owner endSheet:sheet returnCode:NSModalResponseCancel];
                }
            }];
            [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
        }
    }
}
