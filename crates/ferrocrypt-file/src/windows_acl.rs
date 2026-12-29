//! Creating files only the current user can open.
//!
//! `std` cannot attach a security descriptor at creation time, and setting one
//! afterwards leaves a window in which another process can open the file. This
//! is the only module in the workspace that uses `unsafe`.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// Frees memory that Windows allocated with `LocalAlloc`.
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only constructed from pointers documented to need LocalFree.
        unsafe { LocalFree(self.0) };
    }
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Creates a new file whose protected DACL grants access to the current user
/// and nobody else. Fails if the file exists.
pub(crate) fn create_owner_only(path: &Path) -> io::Result<File> {
    // D:P = protected DACL (no inheritance); one entry: full access for us.
    let sddl: Vec<u16> = format!("D:P(A;;FA;;;{})\0", current_user_sid()?)
        .encode_utf16()
        .collect();
    let mut descriptor = null_mut();
    // SAFETY: `sddl` is NUL-terminated and `descriptor` is a valid out-pointer.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    let descriptor = Local(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };

    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    if path[..path.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor it
    // points to outlive the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            // The same sharing std uses; needed to rename the open file.
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn current_user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the pseudo-handle is always valid; `token` is an out-pointer.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: just opened, and nothing else owns it.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    // u64 elements give the buffer the alignment TOKEN_USER needs. A SID is at
    // most 68 bytes, so this is ample.
    let mut buf = [0u64; 32];
    let mut len = 0;
    // SAFETY: the buffer is writable for the length passed.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        )
    })?;
    let mut text = null_mut();
    // SAFETY: on success the buffer holds a TOKEN_USER whose SID pointer
    // points into the same, still live, buffer.
    check(unsafe {
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &mut text)
    })?;
    let _guard = Local(text.cast());
    let mut sid = String::new();
    let mut p = text.cast_const();
    // SAFETY: `text` is a NUL-terminated string that `_guard` keeps alive.
    unsafe {
        while *p != 0 {
            sid.extend(char::from_u32(u32::from(*p)));
            p = p.add(1);
        }
    }
    Ok(sid)
}
