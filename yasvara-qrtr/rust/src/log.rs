// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-bloat Android logcat backend (`__android_log_write` on Android, `stderr` on host).

use std::ffi::CString;

#[repr(i32)]
#[derive(Clone, Copy, Debug)]
pub enum LogPriority {
    Debug = 3,
    Info = 4,
    Warn = 5,
    Error = 6,
}

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(
        prio: std::ffi::c_int,
        tag: *const std::ffi::c_char,
        text: *const std::ffi::c_char,
    ) -> std::ffi::c_int;
}

pub fn write_log(prio: LogPriority, tag: &str, msg: &str) {
    #[cfg(target_os = "android")]
    {
        if let (Ok(c_tag), Ok(c_msg)) = (CString::new(tag), CString::new(msg)) {
            unsafe {
                __android_log_write(prio as i32, c_tag.as_ptr(), c_msg.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = CString::new("");
        let lvl = match prio {
            LogPriority::Debug => 'D',
            LogPriority::Info => 'I',
            LogPriority::Warn => 'W',
            LogPriority::Error => 'E',
        };
        eprintln!("[{lvl}/{tag}] {msg}");
    }
}

pub struct Logger {
    tag: &'static str,
}

impl Logger {
    #[inline]
    pub const fn new(tag: &'static str) -> Self {
        Self { tag }
    }

    #[inline]
    pub fn info(&self, msg: &str) {
        write_log(LogPriority::Info, self.tag, msg);
    }

    #[inline]
    pub fn warn(&self, msg: &str) {
        write_log(LogPriority::Warn, self.tag, msg);
    }

    #[inline]
    pub fn error(&self, msg: &str) {
        write_log(LogPriority::Error, self.tag, msg);
    }
}

#[macro_export]
macro_rules! ylog_i {
    ($tag:expr, $($arg:tt)*) => {
        $crate::log::write_log($crate::log::LogPriority::Info, $tag, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! ylog_w {
    ($tag:expr, $($arg:tt)*) => {
        $crate::log::write_log($crate::log::LogPriority::Warn, $tag, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! ylog_e {
    ($tag:expr, $($arg:tt)*) => {
        $crate::log::write_log($crate::log::LogPriority::Error, $tag, &format!($($arg)*))
    };
}
