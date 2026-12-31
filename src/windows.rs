// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::ffi::{CStr, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleFileNameW,
    GetModuleHandleExW, GetProcAddress, LOAD_LIBRARY_FLAGS, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LoadLibraryExW,
};

const MAX_PATH_LEN: usize = 32768;

#[derive(Clone, Copy)]
pub struct Library {
    module: HMODULE,
}

impl Library {
    pub fn load(path: &Path, flags: LOAD_LIBRARY_FLAGS) -> io::Result<Library> {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();

        let module = unsafe { LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), flags) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }

        Ok(Library { module })
    }

    pub fn load_system(name: &str) -> io::Result<Library> {
        Library::load(Path::new(name), LOAD_LIBRARY_SEARCH_SYSTEM32)
    }

    pub unsafe fn get<T: Copy>(&self, name: &CStr) -> io::Result<T> {
        const {
            assert!(std::mem::size_of::<T>() == std::mem::size_of::<*const c_void>());
        }

        match unsafe { GetProcAddress(self.module, name.as_ptr() as *const u8) } {
            Some(f) => Ok(unsafe { std::mem::transmute_copy(&f) }),
            None => Err(io::Error::last_os_error()),
        }
    }
}

pub fn get_module_dir() -> io::Result<PathBuf> {
    let mut module: HMODULE = std::ptr::null_mut();
    let ret = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            get_module_dir as *const () as *const u16,
            &mut module,
        )
    };
    if ret == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0u16; MAX_PATH_LEN];
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return Err(io::Error::last_os_error());
    }

    let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));

    path.parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

pub fn to_wide(arg: &str) -> Vec<u16> {
    arg.encode_utf16().chain([0]).collect()
}

pub fn check_err(code: u32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }

    Err(io::Error::from_raw_os_error(code as i32))
}

pub fn has_err_code(err: &io::Error, codes: &[u32]) -> bool {
    err.raw_os_error()
        .is_some_and(|code| codes.contains(&(code as u32)))
}

#[cfg(test)]
mod tests {
    use super::*;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND};

    #[test]
    fn test_library() {
        let lib = Library::load_system("kernel32.dll").unwrap();
        let f: unsafe extern "system" fn() -> u32 =
            unsafe { lib.get(c"GetCurrentProcessId") }.unwrap();
        assert_eq!(unsafe { f() }, std::process::id());

        assert!(unsafe { lib.get::<unsafe extern "system" fn()>(c"InvalidOctelium") }.is_err());
        assert!(Library::load_system("invalid-octelium.dll").is_err());
    }

    #[test]
    fn test_get_module_dir() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            get_module_dir().unwrap().canonicalize().unwrap(),
            exe.parent().unwrap().canonicalize().unwrap()
        );
    }

    #[test]
    fn test_check_err() {
        check_err(0).unwrap();
        let err = check_err(ERROR_NOT_FOUND).unwrap_err();
        assert!(has_err_code(&err, &[ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND]));
        assert!(!has_err_code(&err, &[ERROR_FILE_NOT_FOUND]));
        assert!(!has_err_code(
            &io::ErrorKind::TimedOut.into(),
            &[ERROR_NOT_FOUND]
        ));
    }
}
