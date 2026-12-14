//! Decodes a program's output with the system's locale encoding, each bad sequence replaced, the
//! way Python's `subprocess` text mode decodes it.

/// Decode a program's output with the locale encoding, the ANSI code page on Windows and UTF-8
/// elsewhere, each `\r\n` and lone `\r` made a `\n`. Takes the bytes. Returns the text.
pub fn locale_text(bytes: &[u8]) -> String {
    let text = platform::locale_text(bytes);
    if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n") } else { text }
}

/// Decode bytes in a Windows code page, each sequence the code page does not define replaced by
/// U+FFFD. Takes the bytes and the code page. Returns the text, or None off Windows.
pub fn code_page_text(bytes: &[u8], code_page: u32) -> Option<String> {
    platform::code_page_text(bytes, code_page)
}

#[cfg(not(windows))]
mod platform {
    pub(super) fn locale_text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    pub(super) fn code_page_text(_bytes: &[u8], _code_page: u32) -> Option<String> {
        None
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use windows_sys::Win32::Globalization::{GetACP, IsDBCSLeadByteEx, MultiByteToWideChar, MB_ERR_INVALID_CHARS};

    const UTF8_CODE_PAGE: u32 = 65001;

    pub(super) fn locale_text(bytes: &[u8]) -> String {
        // SAFETY: GetACP takes no arguments and only reads the system's setting.
        let code_page = unsafe { GetACP() };
        code_page_text(bytes, code_page).unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
    }

    /// Convert one run of bytes, refusing a sequence the code page does not define.
    fn converted(bytes: &[u8], code_page: u32) -> Option<Vec<u16>> {
        let length = i32::try_from(bytes.len()).ok()?;
        // SAFETY: the input pointer and length describe `bytes`, and a null output asks for the size.
        let needed = unsafe { MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, bytes.as_ptr(), length, std::ptr::null_mut(), 0) };
        if needed <= 0 {
            return None;
        }
        let mut wide = vec![0u16; needed as usize];
        // SAFETY: `wide` holds exactly the size the first call asked for.
        let written = unsafe { MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, bytes.as_ptr(), length, wide.as_mut_ptr(), needed) };
        (written == needed).then_some(wide)
    }

    pub(super) fn code_page_text(bytes: &[u8], code_page: u32) -> Option<String> {
        if code_page == UTF8_CODE_PAGE {
            return Some(String::from_utf8_lossy(bytes).into_owned());
        }
        if bytes.is_empty() {
            return Some(String::new());
        }
        if let Some(wide) = converted(bytes, code_page) {
            return Some(String::from_utf16_lossy(&wide));
        }
        let mut text = String::new();
        let mut at = 0;
        while at < bytes.len() {
            // SAFETY: IsDBCSLeadByteEx only reads its two arguments.
            let lead = unsafe { IsDBCSLeadByteEx(code_page, bytes[at]) } != 0;
            let width = if lead && at + 1 < bytes.len() { 2 } else { 1 };
            match converted(&bytes[at..at + width], code_page) {
                Some(wide) => text.push_str(&String::from_utf16_lossy(&wide)),
                None => text.push('\u{fffd}'),
            }
            at += width;
        }
        Some(text)
    }
}
