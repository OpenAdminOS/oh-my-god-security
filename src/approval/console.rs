use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, RawHandle};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FlushConsoleInputBuffer(input: RawHandle) -> i32;
    fn ReadConsoleW(
        input: RawHandle,
        buf: *mut u16,
        len: u32,
        read: *mut u32,
        control: *mut std::ffi::c_void,
    ) -> i32;
    fn WriteConsoleW(
        output: RawHandle,
        buf: *const u16,
        len: u32,
        written: *mut u32,
        reserved: *mut std::ffi::c_void,
    ) -> i32;
}

pub(super) struct Output(pub File);

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
        write_text(text, |chunk| {
            let mut written = 0;
            // SAFETY: the handle and both buffers remain valid for this synchronous call.
            if unsafe {
                WriteConsoleW(
                    self.0.as_raw_handle(),
                    chunk.as_ptr(),
                    chunk.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        })?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // WriteConsoleW is synchronous and this writer has no buffer.
        Ok(())
    }
}

fn write_text(
    mut text: &str,
    mut write: impl FnMut(&[u16]) -> io::Result<usize>,
) -> io::Result<()> {
    // Bound each console call without splitting a surrogate pair.
    while !text.is_empty() {
        let mut end = text.len().min(8192);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let units: Vec<_> = text[..end].encode_utf16().collect();
        if write(&units)? != units.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        text = &text[end..];
    }
    Ok(())
}

#[test]
fn unicode_preview_preserves_whole_characters_and_requires_complete_writes() {
    let path = format!("{}🦀/資料/é", "a".repeat(8191));
    let mut shown = String::new();
    write_text(&path, |units| {
        shown.push_str(&String::from_utf16(units).unwrap());
        Ok(units.len())
    })
    .unwrap();
    assert_eq!(shown, path);
    assert!(write_text(&path, |units| Ok(units.len() - 1)).is_err());
}

pub(super) fn read_fresh(input: &File) -> io::Result<String> {
    let handle = input.as_raw_handle();
    // SAFETY: input owns the handle for the duration of both operations.
    if unsafe { FlushConsoleInputBuffer(handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    read_line(|buf| {
        let mut read = 0;
        // SAFETY: buf has room for len UTF-16 units and read is writable.
        if unsafe {
            ReadConsoleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(read as usize)
    })
}

const LINE_UNITS: usize = 1024;

fn read_line(mut read: impl FnMut(&mut [u16]) -> io::Result<usize>) -> io::Result<String> {
    let mut units = Vec::new();
    let mut buf = [0; LINE_UNITS];
    loop {
        let n = read(&mut buf)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let part = &buf[..n];
        if let Some(end) = part.iter().position(|&c| c == 10) {
            units.extend_from_slice(&part[..end]);
            // In line mode CR and LF may arrive in separate reads.
            if units.last() == Some(&13) {
                units.pop();
            }
            return String::from_utf16(&units).map_err(io::Error::other);
        }
        units.extend_from_slice(part);
    }
}

#[test]
fn unicode_answer_can_span_reads_but_never_questions() {
    let mut units = "資料🦀é路径\r\nyes\r\n".encode_utf16();
    let answer = read_line(|buf| {
        buf[0] = units.next().unwrap();
        Ok(1)
    })
    .unwrap();
    assert_eq!(answer, "資料🦀é路径");
    assert!(read_line(|_| Ok(0)).is_err());
    assert!(read_line(|buf| {
        buf[..2].copy_from_slice(&[0xd800, 10]);
        Ok(2)
    })
    .is_err());
}

#[test]
fn line_ending_is_consumed_across_buffer_boundaries() {
    for size in [LINE_UNITS - 1, LINE_UNITS, LINE_UNITS + 1] {
        let answer = "é".repeat(size);
        let line: Vec<_> = format!("{answer}\r\n").encode_utf16().collect();
        let mut chunks = line.chunks(LINE_UNITS);
        let actual = read_line(|buf| {
            let chunk = chunks.next().unwrap();
            buf[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        })
        .unwrap();
        assert_eq!(actual, answer);
        assert!(chunks.next().is_none());
    }
}
