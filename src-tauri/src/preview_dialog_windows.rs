use super::*;
use std::{cell::RefCell, mem::size_of, thread};
use windows::{
    core::{HRESULT, PCWSTR},
    Win32::{
        Foundation::{FILETIME, HWND, LPARAM, SYSTEMTIME, WPARAM},
        System::Time::FileTimeToSystemTime,
        UI::{
            Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK},
            Controls::{
                TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TASKDIALOG_BUTTON,
                TASKDIALOG_NOTIFICATIONS, TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER,
                TDF_EXPANDED_BY_DEFAULT, TDF_POSITION_RELATIVE_TO_WINDOW, TDM_CLICK_BUTTON,
                TDN_TIMER, TD_INFORMATION_ICON,
            },
            Input::KeyboardAndMouse::IsWindowEnabled,
            WindowsAndMessaging::{
                GetAncestor, GetForegroundWindow, GetWindowThreadProcessId, IsWindow, PostMessageW,
                EVENT_SYSTEM_FOREGROUND, GA_ROOTOWNER, IDCANCEL, WINEVENT_OUTOFCONTEXT,
            },
        },
    },
};

const RECHECK: i32 = 100;
const CANCEL: i32 = IDCANCEL.0;

struct ForegroundWatch {
    hook: HWINEVENTHOOK,
    owner: HWND,
    app: tauri::AppHandle,
}

thread_local! {
    static FOREGROUND: RefCell<Option<ForegroundWatch>> = const { RefCell::new(None) };
}

static PRESENTING: AtomicBool = AtomicBool::new(false);

pub(super) fn owns_focus() -> bool {
    PRESENTING.load(Ordering::Acquire)
}

struct WatchGuard;

impl WatchGuard {
    fn start(owner: HWND, app: tauri::AppHandle) -> Result<Self> {
        // SAFETY: this is installed and removed on the GUI thread. The system delivers
        // out-of-context callbacks on that same thread as it pumps native messages.
        let hook = unsafe {
            SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_FOREGROUND,
                None,
                Some(foreground_changed),
                0,
                0,
                WINEVENT_OUTOFCONTEXT,
            )
        };
        if hook.is_invalid() {
            return Err(unavailable());
        }
        // Only exempt the parent's focus transfer once the hook is active.
        if PRESENTING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = unsafe { UnhookWinEvent(hook) };
            return Err(unavailable());
        }
        FOREGROUND.with(|watch| watch.replace(Some(ForegroundWatch { hook, owner, app })));
        Ok(Self)
    }
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        PRESENTING.store(false, Ordering::Release);
        if let Some(watch) = FOREGROUND.with(|watch| watch.take()) {
            // SAFETY: `watch.hook` was installed on the current thread by `start`.
            let _ = unsafe { UnhookWinEvent(watch.hook) };
        }
    }
}

unsafe extern "system" fn foreground_changed(
    hook: HWINEVENTHOOK,
    _event: u32,
    foreground: HWND,
    _object: i32,
    _child: i32,
    _event_thread: u32,
    _time: u32,
) {
    let active = FOREGROUND.with(|watch| {
        watch
            .borrow()
            .as_ref()
            .filter(|watch| watch.hook == hook)
            .map(|watch| (watch.owner, watch.app.clone()))
    });
    if let Some((owner, app)) = active {
        // A queued notification may refer to a now-destroyed TaskDialog.
        let foreground = unsafe {
            if IsWindow(Some(foreground)).as_bool() {
                foreground
            } else {
                GetForegroundWindow()
            }
        };
        lock_if_outside(&app, owner, foreground);
    }
}

fn lock_if_outside(app: &tauri::AppHandle, owner: HWND, foreground: HWND) {
    // SAFETY: GetAncestor accepts an HWND from the foreground notification or query.
    if !foreground.is_invalid()
        && foreground != owner
        && unsafe { GetAncestor(foreground, GA_ROOTOWNER) } != owner
    {
        crate::app_lock::lock_window(app, true);
    }
}

pub(super) fn utc_parts(unix_ms: u64) -> Result<[i32; 6]> {
    // FILETIME is in 100 ns units since 1601-01-01. The Unix epoch is 11,644,473,600 s later.
    let ticks = unix_ms
        .checked_mul(10_000)
        .and_then(|ticks| ticks.checked_add(116_444_736_000_000_000))
        .ok_or_else(unavailable)?;
    let stamp = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut time = SYSTEMTIME::default();
    // SAFETY: both timestamp structures are initialized and `time` is writable.
    unsafe { FileTimeToSystemTime(&stamp, &mut time) }.map_err(|_| unavailable())?;
    let fields = [
        time.wYear,
        time.wMonth,
        time.wDay,
        time.wHour,
        time.wMinute,
        time.wSecond,
    ];
    Ok(fields.map(i32::from))
}

pub(super) fn open(
    window: &tauri::WebviewWindow,
    text: DialogText,
    live: Arc<AtomicBool>,
    sender: mpsc::Sender<Result<bool>>,
) {
    use tauri::Manager;

    let Ok(owner) = window.hwnd() else {
        let _ = sender.send(Err(unavailable()));
        return;
    };
    let owner = owner.0 as usize;
    let app = window.app_handle().clone();
    let response = sender.clone();
    // Keep Tao's main event handler free while the task dialog pumps its modal loop.
    // Page loads and cancellations can still reach AppLock and the plan registry.
    let thread = thread::Builder::new()
        .name("preview-dialog".into())
        .spawn(move || {
            let _ = response.send(show(HWND(owner as _), app, text, &live));
        });
    if thread.is_err() {
        let _ = sender.send(Err(unavailable()));
    }
}

fn show(owner: HWND, app: tauri::AppHandle, text: DialogText, live: &AtomicBool) -> Result<bool> {
    if !live.load(Ordering::Acquire) {
        return Ok(false);
    }
    let mut process = 0;
    // SAFETY: these queries validate the owner handle obtained on Tauri's main thread.
    unsafe { GetWindowThreadProcessId(owner, Some(&mut process)) };
    if process != std::process::id()
        || unsafe { GetForegroundWindow() } != owner
        || !unsafe { IsWindowEnabled(owner) }.as_bool()
    {
        return Err(unavailable());
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
    let title = wide(text.title);
    let summary = wide(&text.summary);
    let details = wide(&text.details);
    let show_details = wide(text.show_details);
    let hide_details = wide(text.hide_details);
    let cancel = wide(text.cancel);
    let recheck = wide(text.recheck);
    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: RECHECK,
            pszButtonText: PCWSTR(recheck.as_ptr()),
        },
        TASKDIALOG_BUTTON {
            nButtonID: CANCEL,
            pszButtonText: PCWSTR(cancel.as_ptr()),
        },
    ];
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: owner,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
            | TDF_CALLBACK_TIMER
            | TDF_EXPANDED_BY_DEFAULT
            | TDF_POSITION_RELATIVE_TO_WINDOW,
        pszMainInstruction: PCWSTR(title.as_ptr()),
        pszContent: PCWSTR(summary.as_ptr()),
        pszExpandedInformation: PCWSTR(details.as_ptr()),
        pszExpandedControlText: PCWSTR(hide_details.as_ptr()),
        pszCollapsedControlText: PCWSTR(show_details.as_ptr()),
        Anonymous1: TASKDIALOGCONFIG_0 {
            pszMainIcon: TD_INFORMATION_ICON,
        },
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: CANCEL,
        cxWidth: 350,
        pfCallback: Some(dialog_callback),
        lpCallbackData: (live as *const AtomicBool) as isize,
        ..Default::default()
    };
    let watch = WatchGuard::start(owner, app.clone())?;
    let foreground = unsafe { GetForegroundWindow() };
    if foreground != owner || !live.load(Ordering::Acquire) {
        drop(watch);
        lock_if_outside(&app, owner, foreground);
        return Ok(false);
    }
    let mut answer = CANCEL;
    // SAFETY: controls, strings and the atomic flag outlive the modal Win32 loop. This loop
    // pumps its own message queue, while the validity checks run on the Rust worker.
    let result = unsafe { TaskDialogIndirect(&config, Some(&mut answer), None, None) };
    drop(watch);
    // Main focus can already be false when the dialog closes. Account for a foreground
    // change whose notification has not been dispatched by the nested loop yet.
    lock_if_outside(&app, owner, unsafe { GetForegroundWindow() });
    result.map_err(|_| unavailable())?;
    Ok(answer == RECHECK && live.load(Ordering::Acquire))
}

unsafe extern "system" fn dialog_callback(
    dialog: HWND,
    notification: TASKDIALOG_NOTIFICATIONS,
    _wp: WPARAM,
    _lp: LPARAM,
    context: isize,
) -> HRESULT {
    // SAFETY: the atomic passed by `show` is live until TaskDialogIndirect returns.
    let live = unsafe { &*(context as *const AtomicBool) };
    if notification == TDN_TIMER && !live.load(Ordering::Acquire) {
        // SAFETY: TaskDialogIndirect owns this valid dialog HWND while invoking the callback.
        let _ = unsafe {
            PostMessageW(
                Some(dialog),
                TDM_CLICK_BUTTON.0 as u32,
                WPARAM(CANCEL as usize),
                LPARAM(0),
            )
        };
    }
    HRESULT(0)
}
