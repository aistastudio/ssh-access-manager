//! Запись выделения терминала и ограниченное чтение открытого ключа для поиска по отпечатку.

#[cfg(not(windows))]
use std::io::Read;
#[cfg(not(windows))]
use std::process::{Command, Stdio};
#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;
#[cfg(not(windows))]
use std::time::Instant;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ssh_access_core::error::{CoreError, Result};
use ssh_access_core::keys::{fingerprint_of_blob, looks_like_private_material};
use zeroize::Zeroizing;

const MAX_BYTES: usize = 16 * 1024;
const MAX_SESSION_COPY_BYTES: usize = 100 * 1024;
#[cfg(any(windows, test))]
const MAX_UTF16_UNITS: usize = MAX_BYTES + 1; // including the terminator
const TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) fn fingerprint_error() -> CoreError {
    CoreError::invalid("Не удалось получить отпечаток открытого ключа из буфера обмена")
}

pub(crate) fn session_copy_error() -> CoreError {
    CoreError::io("Не удалось записать текст в буфер обмена.")
}

pub(crate) fn validate_session_text(text: &str) -> Result<()> {
    if text.is_empty()
        || text.len() > MAX_SESSION_COPY_BYTES
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(CoreError::invalid(
            "Недопустимый текст для копирования из терминала.",
        ));
    }
    Ok(())
}

pub(crate) fn write_session_text(window: &tauri::WebviewWindow, text: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn ssh_write_clipboard(bytes: *const u8, len: usize) -> i32;
        }
        let _ = window;
        // SAFETY: the string stays valid through the synchronous AppKit write.
        if unsafe { ssh_write_clipboard(text.as_ptr(), text.len()) } == 1 {
            return Ok(());
        }
        Err(session_copy_error())
    }
    #[cfg(windows)]
    {
        let hwnd = window.hwnd().map_err(|_| session_copy_error())?;
        windows_clipboard::write_unicode_text(hwnd, text)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (window, text);
        Err(session_copy_error())
    }
}

#[cfg(not(windows))]
pub(crate) fn fingerprint_from_command(command: &mut Command) -> Result<String> {
    let bytes = bounded_output(command, TIMEOUT)?;
    fingerprint_from_bytes(&bytes).ok_or_else(fingerprint_error)
}

#[cfg(not(windows))]
fn bounded_output(command: &mut Command, timeout: Duration) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| fingerprint_error())?;
    let result = (|| {
        let pipe = child.stdout.take().ok_or_else(fingerprint_error)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .spawn(move || {
                let mut bytes = Zeroizing::new(Vec::new());
                let result = pipe
                    .take((MAX_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map(|_| bytes);
                let _ = sender.send(result);
            })
            .map_err(|_| fingerprint_error())?;
        let deadline = Instant::now() + timeout;
        let bytes = receiver
            .recv_timeout(timeout)
            .map_err(|_| fingerprint_error())?
            .map_err(|_| fingerprint_error())?;
        if bytes.len() > MAX_BYTES {
            return Err(fingerprint_error());
        }
        loop {
            if let Some(status) = child.try_wait().map_err(|_| fingerprint_error())? {
                return if status.success() {
                    Ok(bytes)
                } else {
                    Err(fingerprint_error())
                };
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(fingerprint_error());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(windows)]
pub(crate) fn fingerprint_from_windows_clipboard() -> Result<String> {
    static ACTIVE: AtomicBool = AtomicBool::new(false);
    single_clipboard_request(&ACTIVE, TIMEOUT, || {
        let text = windows_clipboard::read_unicode_text()?;
        fingerprint_from_bytes(text.as_bytes()).ok_or_else(fingerprint_error)
    })
}

#[cfg(any(windows, test))]
struct ClipboardRequest(&'static AtomicBool);

#[cfg(any(windows, test))]
impl Drop for ClipboardRequest {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(any(windows, test))]
fn single_clipboard_request(
    active: &'static AtomicBool,
    timeout: Duration,
    work: impl FnOnce() -> Result<String> + Send + 'static,
) -> Result<String> {
    active
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| fingerprint_error())?;
    let guard = ClipboardRequest(active);
    let (sender, receiver) = mpsc::sync_channel(1);
    // GetClipboardData can wait for a delayed-rendering clipboard owner.
    // Keep ownership of the request in its worker until the OS call returns.
    std::thread::Builder::new()
        .spawn(move || {
            let result = work();
            drop(guard);
            let _ = sender.send(result);
        })
        .map_err(|_| fingerprint_error())?;
    receiver
        .recv_timeout(timeout)
        .map_err(|_| fingerprint_error())?
}

#[cfg(any(windows, test))]
fn decode_clipboard_utf16(units: &[u16]) -> Option<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::with_capacity(units.len()));
    for value in char::decode_utf16(units.iter().copied()) {
        let ch = value.ok()?;
        if text.len() + ch.len_utf8() > MAX_BYTES {
            return None;
        }
        text.push(ch);
    }
    Some(text)
}

/// # Safety
/// The pointer must be aligned, and the memory must remain readable for
/// `capacity.min(MAX_UTF16_UNITS)` words. The text through its terminator
/// (or the bounded prefix if there is no terminator) must be initialized and
/// must not change during the read.
#[cfg(any(windows, test))]
unsafe fn read_clipboard_utf16(pointer: *const u16, capacity: usize) -> Option<Zeroizing<String>> {
    for index in 0..capacity.min(MAX_UTF16_UNITS) {
        // SAFETY: the index is within the bounded readable allocation.
        if unsafe { pointer.add(index).read() } == 0 {
            // SAFETY: the scan confirmed the initialized text prefix and
            // terminator. The allocation remains stable until decoding ends.
            let units = unsafe { std::slice::from_raw_parts(pointer, index) };
            return decode_clipboard_utf16(units);
        }
    }
    None
}

#[cfg(any(windows, test))]
fn session_clipboard_utf16(text: &str) -> Zeroizing<Vec<u16>> {
    // CF_UNICODETEXT uses CRLF, including when tmux sends Unix line endings.
    let mut units = Zeroizing::new(Vec::with_capacity(text.len() + 1));
    for unit in text.encode_utf16() {
        if unit == 10 && units.last() != Some(&13) {
            units.push(13);
        }
        units.push(unit);
    }
    units.push(0);
    units
}

#[test]
fn session_copy_windows_line_endings() {
    let units = session_clipboard_utf16("текст\n🔑\r\n\n");
    assert_eq!(String::from_utf16(&units).unwrap(), "текст\r\n🔑\r\n\r\n\0");
}

#[cfg(windows)]
mod windows_clipboard {
    use super::*;
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows::Win32::System::Ole::CF_UNICODETEXT;

    struct ClipboardGuard;

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: this guard only exists after OpenClipboard succeeds.
            let _ = unsafe { CloseClipboard() };
        }
    }

    struct GlobalLockGuard(HGLOBAL);

    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            // SAFETY: this guard owns a successful lock, not the allocation.
            let _ = unsafe { GlobalUnlock(self.0) };
        }
    }

    struct OwnedGlobal(HGLOBAL);

    impl Drop for OwnedGlobal {
        fn drop(&mut self) {
            // SAFETY: the guard owns this unlocked allocation.
            let _ = unsafe { GlobalFree(Some(self.0)) };
        }
    }

    pub(super) fn write_unicode_text(owner: HWND, text: &str) -> Result<()> {
        let units = session_clipboard_utf16(text);
        // SAFETY: at most two units per validated input byte plus a terminator.
        let memory = OwnedGlobal(
            unsafe { GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(units.as_slice())) }
                .map_err(|_| session_copy_error())?,
        );
        {
            // SAFETY: this is our own movable global memory allocation.
            let pointer = unsafe { GlobalLock(memory.0) }.cast::<u16>();
            if pointer.is_null() {
                return Err(session_copy_error());
            }
            let _lock = GlobalLockGuard(memory.0);
            // SAFETY: the locked allocation has space for all units and does not overlap them.
            unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), pointer, units.len()) };
        }
        // SAFETY: owner is the invoking native window and access stays on this thread.
        unsafe { OpenClipboard(Some(owner)) }.map_err(|_| session_copy_error())?;
        let _clipboard = ClipboardGuard;
        // SAFETY: the clipboard is open and the window can take ownership.
        unsafe { EmptyClipboard() }.map_err(|_| session_copy_error())?;
        // SAFETY: the handle contains unlocked, movable, NUL-terminated UTF-16.
        unsafe { SetClipboardData(CF_UNICODETEXT.0.into(), Some(HANDLE(memory.0 .0))) }
            .map_err(|_| session_copy_error())?;
        std::mem::forget(memory); // SetClipboardData owns the allocation after success.
        Ok(())
    }

    pub(super) fn read_unicode_text() -> Result<Zeroizing<String>> {
        // SAFETY: access is scoped to this thread by ClipboardGuard.
        unsafe { OpenClipboard(None) }.map_err(|_| fingerprint_error())?;
        let _clipboard = ClipboardGuard;
        // SAFETY: the clipboard is open; CF_UNICODETEXT is a global-memory format.
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT.0.into()) }
            .map_err(|_| fingerprint_error())?;
        let memory = HGLOBAL(handle.0);
        let unit_size = std::mem::size_of::<u16>();
        // SAFETY: GetClipboardData succeeded and the clipboard is still open.
        let size = unsafe { GlobalSize(memory) };
        if size < unit_size {
            return Err(fingerprint_error());
        }
        // SAFETY: the clipboard-owned handle remains valid. Do not free it.
        let pointer = unsafe { GlobalLock(memory) }.cast::<u16>();
        if pointer.is_null() {
            return Err(fingerprint_error());
        }
        let _lock = GlobalLockGuard(memory);
        if pointer.align_offset(std::mem::align_of::<u16>()) != 0 {
            return Err(fingerprint_error());
        }
        // SAFETY: the global memory remains locked, is aligned for u16, and
        // GlobalSize gives its readable capacity. CF_UNICODETEXT provides a
        // NUL-terminated UTF-16 string. Do not construct a slice of its padding.
        unsafe { read_clipboard_utf16(pointer, size / unit_size) }.ok_or_else(fingerprint_error)
    }
}

fn fingerprint_from_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    // A .pub line may have a single LF or CRLF terminator.
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line
        .chars()
        .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
        || looks_like_private_material(line)
    {
        return None;
    }
    let mut fields = line.split([' ', '\t']).filter(|s| !s.is_empty());
    let algorithm = fields.next()?;
    let encoded = fields.next()?;
    let blob = Zeroizing::new(STANDARD.decode(encoded).ok()?);
    if STANDARD.encode(&*blob) != encoded {
        return None;
    }
    validate_key_blob(algorithm, &blob)?;
    Some(fingerprint_of_blob(&blob))
}

fn take_bytes<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let value = rest.get(..len)?;
    *rest = rest.get(len..)?;
    Some(value)
}

fn ssh_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = u32::from_be_bytes(take_bytes(rest, 4)?.try_into().ok()?) as usize;
    take_bytes(rest, size)
}

// Keep the supported types and wire framing in sync with audit.py.
// Validation concerns wire structure.
fn validate_key_blob(algorithm: &str, mut rest: &[u8]) -> Option<()> {
    if ssh_string(&mut rest)? != algorithm.as_bytes() {
        return None;
    }
    let (plain, certificate) = match algorithm.strip_suffix("-cert-v01@openssh.com") {
        Some("sk-ssh-ed25519") => ("sk-ssh-ed25519@openssh.com", true),
        Some("sk-ecdsa-sha2-nistp256") => ("sk-ecdsa-sha2-nistp256@openssh.com", true),
        Some(name) if !name.contains('@') => (name, true),
        Some(_) => return None,
        None => (algorithm, false),
    };
    if certificate {
        ssh_string(&mut rest)?; // nonce
    }
    match plain {
        "ssh-rsa" | "ssh-dss" => {
            let count = if plain == "ssh-rsa" { 2 } else { 4 };
            for _ in 0..count {
                let value = ssh_string(&mut rest)?;
                if value.first()? & 0x80 != 0 || !value.iter().any(|&byte| byte != 0) {
                    return None;
                }
            }
        }
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            if ssh_string(&mut rest)?.len() != 32 {
                return None;
            }
        }
        "ssh-ed448" => {
            if ssh_string(&mut rest)?.len() != 57 {
                return None;
            }
        }
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            validate_point(&mut rest, b"nistp256", 32)?;
        }
        "ecdsa-sha2-nistp384" => validate_point(&mut rest, b"nistp384", 48)?,
        "ecdsa-sha2-nistp521" => validate_point(&mut rest, b"nistp521", 66)?,
        _ => return None,
    }
    if plain.starts_with("sk-") {
        ssh_string(&mut rest)?; // application
    }
    if certificate {
        take_bytes(&mut rest, 12)?; // serial and certificate type
        ssh_string(&mut rest)?; // key id
        ssh_string(&mut rest)?; // principals
        take_bytes(&mut rest, 16)?; // validity interval

        // Critical options, extensions, reserved, signing key and signature.
        for _ in 0..5 {
            ssh_string(&mut rest)?;
        }
    }
    rest.is_empty().then_some(())
}

fn validate_point(rest: &mut &[u8], curve: &[u8], size: usize) -> Option<()> {
    if ssh_string(rest)? != curve {
        return None;
    }
    let point = ssh_string(rest)?;
    match point.first()? {
        4 if point.len() == 1 + 2 * size => Some(()),
        2 | 3 if point.len() == 1 + size => Some(()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_copy_limits_utf8_bytes_and_rejects_control_codes() {
        assert!(validate_session_text("строка 🔑\t123\r\n").is_ok());
        assert!(validate_session_text("").is_err());
        for control in ('\u{0}'..='\u{1f}').chain('\u{7f}'..='\u{9f}') {
            assert_eq!(
                validate_session_text(&format!("a{control}b")).is_ok(),
                matches!(control, '\r' | '\n' | '\t')
            );
        }
        let at_limit = "я".repeat(MAX_SESSION_COPY_BYTES / 2);
        assert!(validate_session_text(&at_limit).is_ok());
        assert!(validate_session_text(&format!("{at_limit}a")).is_err());
    }

    const PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2";
    const FINGERPRINT: &str = "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk";

    fn ssh_field(blob: &mut Vec<u8>, field: &[u8]) {
        blob.extend_from_slice(&(field.len() as u32).to_be_bytes());
        blob.extend_from_slice(field);
    }

    fn fixture(algorithm: &str, fields: &[&[u8]], certificate: bool) -> Vec<u8> {
        let mut blob = Vec::new();
        ssh_field(&mut blob, algorithm.as_bytes());
        if certificate {
            ssh_field(&mut blob, b"fixture nonce");
        }
        for field in fields {
            ssh_field(&mut blob, field);
        }
        if certificate {
            blob.extend_from_slice(&[0; 12]);
            ssh_field(&mut blob, b"fixture key id");
            ssh_field(&mut blob, b"");
            blob.extend_from_slice(&[0; 16]);
            for _ in 0..5 {
                ssh_field(&mut blob, b"");
            }
        }
        blob
    }

    fn fingerprint(algorithm: &str, blob: &[u8]) -> Option<String> {
        fingerprint_from_bytes(format!("{algorithm} {}", STANDARD.encode(blob)).as_bytes())
    }

    #[test]
    fn fingerprint_matches_openssh_and_ignores_comment() {
        for text in [
            PUB.to_owned(),
            format!("{PUB}\n"),
            format!(" \t{PUB}\tкомментарий к ключу\r\n"),
        ] {
            assert_eq!(
                fingerprint_from_bytes(text.as_bytes()).as_deref(),
                Some(FINGERPRINT)
            );
        }
    }

    fn clipboard_units(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn decode_clipboard_fixture(units: &[u16]) -> Option<Zeroizing<String>> {
        // SAFETY: the fixture is an aligned, initialized and stable slice.
        unsafe { read_clipboard_utf16(units.as_ptr(), units.len()) }
    }

    #[test]
    fn unicode_clipboard_decoding_is_bounded_and_strict() {
        let line = format!("{PUB} комментарий 🔑\r\n");
        let mut units = clipboard_units(&line);
        // GlobalSize can include padding beyond the terminating NUL.
        units.extend_from_slice(&[0, 0xffff]);
        let text = decode_clipboard_fixture(&units).unwrap();
        assert_eq!(&*text, &line);
        assert_eq!(
            fingerprint_from_bytes(text.as_bytes()).as_deref(),
            Some(FINGERPRINT)
        );

        assert!(decode_clipboard_fixture(&[]).is_none());
        assert!(decode_clipboard_fixture(&[65]).is_none());
        assert!(decode_clipboard_fixture(&[0xd800, 0]).is_none());
        assert!(decode_clipboard_fixture(&[0xdc00, 0]).is_none());
        let ascii = "x".repeat(MAX_BYTES);
        let mut padded = clipboard_units(&ascii);
        padded.extend_from_slice(&[0xd800, 0xffff, 0x41]);
        assert_eq!(decode_clipboard_fixture(&padded).unwrap().len(), MAX_BYTES);
        assert!(decode_clipboard_fixture(&clipboard_units(&format!("{ascii}x"))).is_none());

        let mut oversized_without_terminator = vec![65; MAX_UTF16_UNITS];
        oversized_without_terminator.push(0);
        assert!(decode_clipboard_fixture(&oversized_without_terminator).is_none());

        let mut oversized_buffer = clipboard_units("small");
        oversized_buffer.resize(MAX_UTF16_UNITS * 2, 0xd800);
        assert_eq!(
            &*decode_clipboard_fixture(&oversized_buffer).unwrap(),
            "small"
        );

        let multibyte = "я".repeat(MAX_BYTES / 2);
        assert_eq!(
            decode_clipboard_fixture(&clipboard_units(&multibyte))
                .unwrap()
                .len(),
            MAX_BYTES
        );
        assert!(decode_clipboard_fixture(&clipboard_units(&format!("{multibyte}x"))).is_none());
    }

    #[test]
    fn delayed_clipboard_owner_does_not_accumulate_workers() {
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        let (release, blocked) = mpsc::sync_channel(1);
        let start = std::time::Instant::now();
        assert!(
            single_clipboard_request(&ACTIVE, Duration::from_millis(100), move || {
                blocked.recv().unwrap();
                Ok(FINGERPRINT.to_owned())
            })
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(ACTIVE.load(Ordering::Acquire));
        assert!(
            single_clipboard_request(&ACTIVE, Duration::from_secs(1), || {
                Ok("unexpected second worker".to_owned())
            })
            .is_err()
        );

        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while ACTIVE.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            single_clipboard_request(&ACTIVE, Duration::from_secs(2), || Ok(
                FINGERPRINT.to_owned()
            ))
            .unwrap(),
            FINGERPRINT
        );
    }

    #[test]
    fn invalid_clipboard_text_is_rejected() {
        for text in [
            "".to_owned(),
            " \t\r\n".to_owned(),
            "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk".to_owned(),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----"
                .to_owned(),
            format!("no-pty {PUB}"),
            format!("from=\"example.invalid\" {PUB}"),
            format!("{PUB}fixture"),
            format!("{PUB}\n{PUB}"),
            format!("{PUB}\n\n"),
            format!("\n{PUB}"),
            format!("{PUB}\rcomment"),
            format!("{PUB}\r"),
            format!("{PUB} comment\0"),
            format!("{PUB} comment\u{2028}another line"),
            format!("{PUB} -----BEGIN PRIVATE KEY-----"),
            format!("{PUB}="),
            PUB.replacen("ssh-ed25519", "ssh-rsa", 1),
        ] {
            assert!(fingerprint_from_bytes(text.as_bytes()).is_none());
        }
        assert!(fingerprint_from_bytes(b"\xff").is_none());

        let text = format!("{PUB} {}", "x".repeat(MAX_BYTES - PUB.len() - 1));
        assert_eq!(text.len(), MAX_BYTES);
        assert_eq!(
            fingerprint_from_bytes(text.as_bytes()).as_deref(),
            Some(FINGERPRINT)
        );
        assert!(fingerprint_from_bytes(format!("{text}x").as_bytes()).is_none());
    }

    #[test]
    fn all_audit_key_shapes_and_certificates_are_supported() {
        let mut p256 = [1; 65];
        p256[0] = 4;
        let mut p384 = [1; 49];
        p384[0] = 2;
        let mut p521 = [1; 67];
        p521[0] = 3;
        let ed25519: &[u8] = &[1; 32];
        let ed448: &[u8] = &[1; 57];
        let variants: &[(&str, &[&[u8]])] = &[
            ("ssh-rsa", &[b"\x01", b"\0\x80"]),
            ("ssh-dss", &[b"\x01", b"\x02", b"\x03", b"\x04"]),
            ("ssh-ed25519", &[ed25519]),
            ("ssh-ed448", &[ed448]),
            ("ecdsa-sha2-nistp256", &[b"nistp256", &p256]),
            ("ecdsa-sha2-nistp384", &[b"nistp384", &p384]),
            ("ecdsa-sha2-nistp521", &[b"nistp521", &p521]),
            ("sk-ssh-ed25519@openssh.com", &[ed25519, b"ssh:fixture"]),
            (
                "sk-ecdsa-sha2-nistp256@openssh.com",
                &[b"nistp256", &p256, b"ssh:fixture"],
            ),
        ];
        for &(name, fields) in variants {
            let cert = format!(
                "{}-cert-v01@openssh.com",
                name.strip_suffix("@openssh.com").unwrap_or(name)
            );
            for (algorithm, certificate) in [(name, false), (cert.as_str(), true)] {
                let blob = fixture(algorithm, fields, certificate);
                assert_eq!(
                    fingerprint(algorithm, &blob),
                    Some(fingerprint_of_blob(&blob)),
                    "{algorithm}"
                );
                // Incomplete or extraneous fields do not count as a key.
                assert!(fingerprint(algorithm, &blob[..blob.len() - 1]).is_none());
                let mut trailing = blob;
                trailing.push(0);
                assert!(fingerprint(algorithm, &trailing).is_none());
            }
        }
    }

    #[test]
    fn structurally_invalid_keys_are_rejected() {
        let ed: &[u8] = &[1; 32];
        let invalid: &[(&str, &[&[u8]])] = &[
            ("unknown-key-type", &[ed]),
            ("ssh-ed25519", &[]),
            ("ssh-ed25519", &[&[1; 31]]),
            ("ssh-ed448", &[ed]),
            ("ssh-rsa", &[b"", b"\x01"]),
            ("ssh-rsa", &[b"\x01", b"\x80"]),
            ("ssh-rsa", &[b"\x01", b"\0\0"]),
            ("ssh-dss", &[b"\x01", b"\x01", b"\x01"]),
            ("ecdsa-sha2-nistp256", &[b"nistp384", &[2; 33]]),
            ("ecdsa-sha2-nistp256", &[b"nistp256", &[0; 33]]),
            ("ecdsa-sha2-nistp256", &[b"nistp256", &[4; 33]]),
            ("sk-ssh-ed25519@openssh.com", &[ed]),
            ("sk-ssh-ed25519", &[ed, b"ssh:fixture"]),
            (
                "sk-ssh-ed25519@openssh.com-cert-v01@openssh.com",
                &[ed, b"ssh:fixture"],
            ),
            ("ssh-rsa-cert-v00@openssh.com", &[b"\x01", b"\x01"]),
        ];
        for &(algorithm, fields) in invalid {
            assert!(
                fingerprint(algorithm, &fixture(algorithm, fields, false)).is_none(),
                "{algorithm}"
            );
        }
        assert!(fingerprint("ssh-ed25519", &[0xff; 4]).is_none());
        let blob = fixture("ssh-ed448", &[&[1; 57]], false);
        let canonical = STANDARD.encode(&blob);
        assert!(canonical.ends_with('='));
        let line = format!("ssh-ed448 {}", canonical.trim_end_matches('='));
        assert!(fingerprint_from_bytes(line.as_bytes()).is_none());
        let mut noncanonical = canonical.into_bytes();
        let penultimate = noncanonical.len() - 2;
        // The last sextet has two unused bits, which must be zero.
        noncanonical[penultimate] = b'F';
        let line = format!("ssh-ed448 {}", std::str::from_utf8(&noncanonical).unwrap());
        assert!(fingerprint_from_bytes(line.as_bytes()).is_none());
        assert!(fingerprint("ssh-ed25519", &blob).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_subprocess_output_is_bounded_and_errors_are_generic() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf fixture; printf secret >&2"]);
        assert_eq!(
            &*bounded_output(&mut command, Duration::from_secs(2)).unwrap(),
            b"fixture"
        );

        for size in [MAX_BYTES, MAX_BYTES + 1] {
            let mut command = Command::new("/usr/bin/head");
            command.args(["-c", &size.to_string(), "/dev/zero"]);
            let result = bounded_output(&mut command, Duration::from_secs(2));
            if size == MAX_BYTES {
                assert_eq!(result.unwrap().len(), size);
            } else {
                assert_eq!(result.unwrap_err().message, fingerprint_error().message);
            }
        }
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf secret >&2; exit 1"]);
        assert_eq!(
            bounded_output(&mut command, Duration::from_secs(2))
                .unwrap_err()
                .message,
            fingerprint_error().message
        );
        let mut command = Command::new("/bin/sleep");
        command.arg("10");
        let start = Instant::now();
        assert_eq!(
            bounded_output(&mut command, Duration::from_millis(100))
                .unwrap_err()
                .message,
            fingerprint_error().message
        );
        assert!(start.elapsed() < Duration::from_secs(2));

        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf fixture; exec 1>&-; exec /bin/sleep 10"]);
        let start = Instant::now();
        assert_eq!(
            bounded_output(&mut command, Duration::from_millis(100))
                .unwrap_err()
                .message,
            fingerprint_error().message
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
