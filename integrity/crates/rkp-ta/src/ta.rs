// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! Isolated Qualcomm `KeymasterUtils` vendor ABI adapter.

#[cfg(target_os = "android")]
mod android_impl {
    use std::{
        ffi::{c_char, c_int, c_void, CStr, CString},
        mem::MaybeUninit,
    };

    use crate::{
        protocol::{response_payload, BUFFER_SIZE},
        Failure,
    };

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 0;
    const SECURITY_LEVEL_TEE: i32 = 1;

    const CONSTRUCTOR: &[u8] = b"_ZN14keymasterutils14KeymasterUtilsC1E26keymaster_security_level_t\0";
    const DESTRUCTOR: &[u8] = b"_ZN14keymasterutils14KeymasterUtilsD1Ev\0";
    const SEND_COMMAND: &[u8] = b"_ZN14keymasterutils14KeymasterUtils8send_cmdEPvjS1_j\0";

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn dlerror() -> *const c_char;
    }

    type Constructor = unsafe extern "C" fn(*mut c_void, i32);
    type Destructor = unsafe extern "C" fn(*mut c_void);
    type SendCommand = unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32) -> i32;

    // The reference client allocates 0x40 bytes for this vendor class. Never inspect it.
    #[repr(C, align(16))]
    struct VendorObject([MaybeUninit<u8>; 0x40]);

    struct Library(*mut c_void);

    impl Drop for Library {
        fn drop(&mut self) {
            unsafe { dlclose(self.0) };
        }
    }

    struct Session {
        object: Box<VendorObject>,
        destructor: Destructor,
        send: SendCommand,
        _library: Library,
    }

    impl Drop for Session {
        fn drop(&mut self) {
            unsafe { (self.destructor)(self.object.as_mut() as *mut VendorObject as *mut c_void) };
        }
    }

    fn last_dlerror() -> String {
        let err = unsafe { dlerror() };
        if err.is_null() {
            "unknown dlerror".into()
        } else {
            unsafe { CStr::from_ptr(err) }.to_string_lossy().into_owned()
        }
    }

    fn symbol(handle: *mut c_void, name: &[u8]) -> Result<*mut c_void, Failure> {
        let pointer = unsafe { dlsym(handle, name.as_ptr().cast()) };
        if pointer.is_null() {
            return Err(Failure::Transport(format!(
                "missing vendor symbol {}: {}",
                String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]),
                last_dlerror()
            )));
        }
        Ok(pointer)
    }

    pub fn exchange(library_path: &str, request: &mut [u8]) -> Result<Vec<u8>, Failure> {
        let path = CString::new(library_path)
            .map_err(|_| Failure::Transport("library path contains NUL".into()))?;
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            return Err(Failure::Transport(format!(
                "cannot load {library_path}: {}",
                last_dlerror()
            )));
        }
        let library = Library(handle);
        let constructor: Constructor = unsafe { std::mem::transmute(symbol(handle, CONSTRUCTOR)?) };
        let destructor: Destructor = unsafe { std::mem::transmute(symbol(handle, DESTRUCTOR)?) };
        let send: SendCommand = unsafe { std::mem::transmute(symbol(handle, SEND_COMMAND)?) };

        let mut object = Box::new(VendorObject([MaybeUninit::new(0); 0x40]));
        unsafe { constructor(object.as_mut() as *mut VendorObject as *mut c_void, SECURITY_LEVEL_TEE) };
        let mut session = Session {
            object,
            destructor,
            send,
            _library: library,
        };

        let mut response = vec![0u8; BUFFER_SIZE];
        response[..4].copy_from_slice(&i32::MIN.to_le_bytes());
        let status = unsafe {
            (session.send)(
                session.object.as_mut() as *mut VendorObject as *mut c_void,
                request.as_mut_ptr().cast(),
                request.len() as u32,
                response.as_mut_ptr().cast(),
                response.len() as u32,
            )
        };
        if status != 0 {
            return Err(Failure::Transport(format!("send_cmd returned {status}")));
        }
        response_payload(&response)
    }
}

#[cfg(target_os = "android")]
pub use android_impl::exchange;

#[cfg(not(target_os = "android"))]
pub fn exchange(_library_path: &str, _request: &mut [u8]) -> Result<Vec<u8>, crate::Failure> {
    Err(crate::Failure::Transport("Android arm64 required".into()))
}
