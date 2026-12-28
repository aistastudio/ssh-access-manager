#import <AppKit/AppKit.h>
#import <stdatomic.h>

// Set before beginSheet: transfers keyboard focus from the Tauri window.
// The real app-deactivation notification still triggers the normal blur policy.
static atomic_bool presenting;
int ssh_login_sheet_active(void) { return atomic_load(&presenting); }

void ssh_watch_deactivation(void (*blur)(void)) {
    [NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidResignActiveNotification
        object:NSApp queue:nil usingBlock:^(NSNotification *note) {
            (void)note;
            if (atomic_load(&presenting)) blur();
        }];
}

// Called on the broker thread. Neither the secure field nor the answer goes
// through the WebView, the terminal emulator, AppleScript, argv or environment.
int ssh_login_prompt(uintptr_t parent, const char *endpoint, int kind, int notice,
                     int english, int allowRemember, char *out, size_t capacity,
                     int (*presentable)(const void *),
                     int (*alive)(const void *), const void *session) {
    @autoreleasepool {
        if ([NSThread isMainThread]) return 0;
        NSString *destination = [NSString stringWithUTF8String:endpoint];
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block NSAlert *alert;
        __block int answer = 0;
        dispatch_async(dispatch_get_main_queue(), ^{
            NSWindow *owner = nil;
            for (NSWindow *candidate in NSApp.windows) {
                if ((uintptr_t)(__bridge void *)candidate == parent) owner = candidate;
            }
            if (!owner || owner.attachedSheet || !destination ||
                (presentable && (!NSApp.active || !presentable(session)))) {
                dispatch_semaphore_signal(done);
                return;
            }
            alert = [NSAlert new];
            NSString *title = english ? @"Password or verification code" : @"Пароль или код подтверждения";
            if (kind == 1) title = english ? @"SSH password" : @"Пароль SSH";
            if (kind == 2) title = english ? @"Key passphrase" : @"Парольная фраза ключа";
            if (kind == 3) title = english ? @"Could not save" : @"Не удалось сохранить";
            alert.messageText = title;
            NSString *hint = @"";
            if (notice == 1) hint = english ? @"\nTry again. Check the value you entered." : @"\nПроверьте введённое значение и повторите попытку.";
            if (notice == 2) hint = english ? @"\nSaved login unavailable. Enter it manually." : @"\nСохранённые данные недоступны. Введите их вручную.";
            if (kind == 3) hint = english ? @"\nContinuing without saving. Check Keychain access." : @"\nВход продолжится без сохранения. Проверьте доступ к Связке ключей.";
            alert.informativeText = [destination stringByAppendingString:hint];
            NSSecureTextField *field = nil;
            if (kind != 3) {
                field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,320,26)];
                field.accessibilityLabel = title;
                alert.accessoryView = field;
                alert.window.initialFirstResponder = field;
                if (allowRemember && kind != 0) {
                    alert.showsSuppressionButton = YES;
                    alert.suppressionButton.title = english ? @"Remember for this profile" : @"Запомнить для этого профиля";
                    alert.suppressionButton.state = NSControlStateValueOff;
                }
                [alert addButtonWithTitle:english ? @"Sign in" : @"Войти"];
                [alert addButtonWithTitle:english ? @"Cancel" : @"Отмена"].keyEquivalent = @"\e";
            } else {
                [alert addButtonWithTitle:@"OK"];
            }
            atomic_store(&presenting, true);
            [alert beginSheetModalForWindow:owner completionHandler:^(NSModalResponse result) {
                if (field && result == NSAlertFirstButtonReturn &&
                    (!presentable || (NSApp.active && presentable(session))) && field.stringValue.length &&
                    [field.stringValue getCString:out maxLength:capacity encoding:NSUTF8StringEncoding]) {
                    answer = allowRemember && kind != 0 &&
                        alert.suppressionButton.state == NSControlStateValueOn ? 2 : 1;
                }
                field.stringValue = @"";
                atomic_store(&presenting, false);
                alert = nil;
                dispatch_semaphore_signal(done);
            }];
        });
        for (int i = 0;; i++) {
            if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC)) == 0)
                return answer;
            if (i >= 599 || !alive(session)) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    NSWindow *sheet = alert.window;
                    [sheet.sheetParent endSheet:sheet returnCode:NSModalResponseCancel];
                });
                dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
                return 0;
            }
        }
    }
}
