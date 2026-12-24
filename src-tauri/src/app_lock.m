#import <AppKit/AppKit.h>
#import <LocalAuthentication/LocalAuthentication.h>

int ssh_write_clipboard(const unsigned char *bytes, size_t length) {
    @autoreleasepool {
        NSString *text = [[NSString alloc] initWithBytes:bytes
                                                 length:length
                                               encoding:NSUTF8StringEncoding];
        if (text == nil) return 0;
        NSPasteboard *pasteboard = NSPasteboard.generalPasteboard;
        [pasteboard clearContents];
        return [pasteboard setString:text forType:NSPasteboardTypeString];
    }
}

static BOOL touchAvailable(LAContext *context) {
    // Check the 10.13.2 selector directly. @available would require a
    // compiler-rt version helper that the Rust release linker does not supply.
    if (![context respondsToSelector:@selector(biometryType)]) return NO;
    if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:nil]) return NO;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
    return context.biometryType == LABiometryTypeTouchID;
#pragma clang diagnostic pop
}

int ssh_touch_available(void) {
    @autoreleasepool { return touchAvailable([LAContext new]); }
}

// Called on a blocking worker, never the main queue. A new context for each
// request avoids reusing an earlier successful authentication.
int ssh_touch_unlock(int english) {
    @autoreleasepool {
        LAContext *context = [LAContext new];
        if (!touchAvailable(context)) return 0;
        context.localizedFallbackTitle = @"";
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block BOOL accepted = NO;
        NSString *reason = english ? @"Unlock SSH Access Manager" : @"Разблокируйте SSH Access Manager";
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                localizedReason:reason
                          reply:^(BOOL success, NSError *error) {
            accepted = success && !error;
            dispatch_semaphore_signal(done);
        }];
        long timeout = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC));
        [context invalidate];
        return timeout == 0 && accepted;
    }
}

void ssh_watch_screen(void (*lock)(void)) {
    @autoreleasepool {
        void (^handler)(NSNotification *) = ^(NSNotification *note) { (void)note; lock(); };
        NSNotificationCenter *center = NSWorkspace.sharedWorkspace.notificationCenter;
        for (NSString *name in @[NSWorkspaceWillSleepNotification, NSWorkspaceScreensDidSleepNotification,
                                 NSWorkspaceSessionDidResignActiveNotification]) {
            [center addObserverForName:name object:nil queue:nil usingBlock:handler];
        }
        [NSDistributedNotificationCenter.defaultCenter addObserverForName:@"com.apple.screenIsLocked"
            object:nil queue:nil usingBlock:handler];
    }
}
