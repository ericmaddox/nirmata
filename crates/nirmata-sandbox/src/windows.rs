//! Windows OS sandbox backend using AppContainer isolation, scoped DACLs,
//! `STARTUPINFOEXW` handle-list hygiene, and Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
//!
//! Portable command-line quoting and environment-block helpers are compiled on all
//! platforms so they can be unit-tested everywhere.

use std::path::Path;

use uuid::Uuid;

use crate::types::SandboxError;

/// Quotes a single command-line argument according to Windows `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // Double all preceding backslashes, then escape the quote.
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }

    // Double trailing backslashes so they don't escape the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a NUL-terminated UTF-16 Windows command line for `CreateProcessW`.
pub fn build_windows_command_line(
    program: &Path,
    args: &[String],
) -> Result<Vec<u16>, SandboxError> {
    let prog_str = program.to_str().ok_or_else(|| {
        SandboxError::SetupFailed("program path is not valid UTF-8".to_string())
    })?;
    if prog_str.is_empty() || prog_str.contains('\0') {
        return Err(SandboxError::SetupFailed(
            "program path must be non-empty and contain no NUL bytes".to_string(),
        ));
    }

    let mut cmdline = quote_windows_arg(prog_str);
    for arg in args {
        if arg.contains('\0') {
            return Err(SandboxError::SetupFailed(
                "command argument contains NUL byte".to_string(),
            ));
        }
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(arg));
    }

    let mut wide: Vec<u16> = cmdline.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Builds a UTF-16 `CREATE_UNICODE_ENVIRONMENT` block from an explicit env allowlist.
///
/// Entries are sorted case-insensitively by key and terminated by a double NUL.
pub fn build_unicode_env_block(
    env_allowlist: &[(String, String)],
) -> Result<Vec<u16>, SandboxError> {
    let mut entries: Vec<(&str, &str)> = Vec::with_capacity(env_allowlist.len());
    for (k, v) in env_allowlist {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(SandboxError::SetupFailed(format!(
                "invalid environment variable key: {k:?}"
            )));
        }
        if v.contains('\0') {
            return Err(SandboxError::SetupFailed(format!(
                "environment variable value for {k:?} contains NUL byte"
            )));
        }
        entries.push((k.as_str(), v.as_str()));
    }

    entries.sort_by_key(|a| a.0.to_ascii_uppercase());

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Generates a unique, valid AppContainer profile name (<= 64 chars) for a sandbox run.
pub fn build_appcontainer_name(run_id: &Uuid) -> String {
    format!("nirmata.sandbox.{}", run_id.simple())
}

#[cfg(windows)]
mod win_impl {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::sync::watch;
    use uuid::Uuid;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS,
        ERROR_SUCCESS, FALSE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, TRUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
        GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
        DeriveAppContainerSidFromAppContainerName,
    };
    use windows_sys::Win32::Security::{
        FreeSid, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
        LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    use super::{build_appcontainer_name, build_unicode_env_block, build_windows_command_line};
    use crate::types::{
        wait_for_kill, CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput,
    };

    const READ_ACCESS_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    const WRITE_ACCESS_MASK: u32 =
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

    fn to_wide_null(s: &OsStr) -> Result<Vec<u16>, SandboxError> {
        let mut wide: Vec<u16> = s.encode_wide().collect();
        if wide.contains(&0) {
            return Err(SandboxError::SetupFailed(
                "wide string contains interior NUL".to_string(),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn last_os_err(context: &str) -> String {
        let code = unsafe { GetLastError() };
        let io_err = std::io::Error::from_raw_os_error(code as i32);
        format!("{context} (win32 error {code}: {io_err})")
    }

    /// RAII wrapper around a Win32 `HANDLE`.
    struct OwnedHandle(HANDLE);

    // SAFETY: Win32 kernel handles are process-wide values safe to transfer across threads.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl OwnedHandle {
        fn new(handle: HANDLE) -> Option<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(handle))
            }
        }

        fn raw(&self) -> HANDLE {
            self.0
        }

        fn into_raw(self) -> HANDLE {
            let h = self.0;
            std::mem::forget(self);
            h
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII wrapper around a per-run Windows AppContainer profile and its SID.
    struct AppContainerProfile {
        name_wide: Vec<u16>,
        sid: PSID,
    }

    // SAFETY: AppContainer SIDs are heap-allocated immutable binary structures owned by this guard.
    unsafe impl Send for AppContainerProfile {}
    unsafe impl Sync for AppContainerProfile {}

    impl AppContainerProfile {
        fn create(name: &str) -> Result<Self, SandboxError> {
            let name_wide = to_wide_null(OsStr::new(name))?;
            let display_wide = to_wide_null(OsStr::new("Nirmata Sandbox"))?;
            let desc_wide = to_wide_null(OsStr::new("Ephemeral Nirmata AI Agent Sandbox"))?;

            let mut sid: PSID = null_mut();
            let hr = unsafe {
                CreateAppContainerProfile(
                    name_wide.as_ptr(),
                    display_wide.as_ptr(),
                    desc_wide.as_ptr(),
                    null(),
                    0,
                    &mut sid,
                )
            };

            // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) == 0x800700B7
            let hr_already_exists = (0x8007_0000_u32 | ERROR_ALREADY_EXISTS) as i32;
            if hr == hr_already_exists {
                let hr2 = unsafe {
                    DeriveAppContainerSidFromAppContainerName(name_wide.as_ptr(), &mut sid)
                };
                if hr2 < 0 || sid.is_null() {
                    return Err(SandboxError::SetupFailed(format!(
                        "DeriveAppContainerSidFromAppContainerName failed: HRESULT 0x{:08x}",
                        hr2 as u32
                    )));
                }
            } else if hr < 0 || sid.is_null() {
                return Err(SandboxError::SetupFailed(format!(
                    "CreateAppContainerProfile failed: HRESULT 0x{:08x}",
                    hr as u32
                )));
            }

            Ok(Self { name_wide, sid })
        }

        fn sid(&self) -> PSID {
            self.sid
        }
    }

    impl Drop for AppContainerProfile {
        fn drop(&mut self) {
            unsafe {
                let _ = DeleteAppContainerProfile(self.name_wide.as_ptr());
                if !self.sid.is_null() {
                    FreeSid(self.sid);
                }
            }
        }
    }

    /// RAII guard that grants scoped DACL ACEs to an AppContainer SID and revokes them on drop.
    ///
    /// Borrows `&'a AppContainerProfile` so Rust statically guarantees ACEs are revoked
    /// BEFORE the AppContainer SID is freed.
    struct AclGrantGuard<'a> {
        profile: &'a AppContainerProfile,
        granted: Vec<Vec<u16>>,
    }

    impl<'a> AclGrantGuard<'a> {
        fn new(profile: &'a AppContainerProfile) -> Self {
            Self {
                profile,
                granted: Vec::new(),
            }
        }

        fn grant(&mut self, path: &Path, access_mask: u32) -> Result<(), SandboxError> {
            if !path.exists() {
                return Err(SandboxError::SetupFailed(format!(
                    "allowed path does not exist: {}",
                    path.display()
                )));
            }

            let is_dir = path.is_dir();
            let path_wide = to_wide_null(path.as_os_str())?;

            let mut old_dacl: *mut ACL = null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            let err = unsafe {
                GetNamedSecurityInfoW(
                    path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut old_dacl,
                    null_mut(),
                    &mut sd,
                )
            };
            if err != ERROR_SUCCESS {
                return Err(SandboxError::SetupFailed(format!(
                    "GetNamedSecurityInfoW failed for {}: win32 error {err}",
                    path.display()
                )));
            }

            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: access_mask,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: if is_dir {
                    SUB_CONTAINERS_AND_OBJECTS_INHERIT
                } else {
                    NO_INHERITANCE
                },
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: self.profile.sid() as *mut u16,
                },
            };

            let mut new_dacl: *mut ACL = null_mut();
            let err = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
            if err != ERROR_SUCCESS {
                unsafe {
                    if !sd.is_null() {
                        LocalFree(sd as _);
                    }
                }
                return Err(SandboxError::SetupFailed(format!(
                    "SetEntriesInAclW(GRANT) failed for {}: win32 error {err}",
                    path.display()
                )));
            }

            let err = unsafe {
                SetNamedSecurityInfoW(
                    path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    new_dacl,
                    null_mut(),
                )
            };

            unsafe {
                if !new_dacl.is_null() {
                    LocalFree(new_dacl as _);
                }
                if !sd.is_null() {
                    LocalFree(sd as _);
                }
            }

            if err != ERROR_SUCCESS {
                return Err(SandboxError::SetupFailed(format!(
                    "SetNamedSecurityInfoW(GRANT) failed for {}: win32 error {err}",
                    path.display()
                )));
            }

            self.granted.push(path_wide);
            Ok(())
        }
    }

    impl Drop for AclGrantGuard<'_> {
        fn drop(&mut self) {
            for path_wide in self.granted.iter().rev() {
                unsafe {
                    let mut old_dacl: *mut ACL = null_mut();
                    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
                    let err = GetNamedSecurityInfoW(
                        path_wide.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        &mut old_dacl,
                        null_mut(),
                        &mut sd,
                    );
                    if err != ERROR_SUCCESS {
                        continue;
                    }

                    let ea = EXPLICIT_ACCESS_W {
                        grfAccessPermissions: 0,
                        grfAccessMode: REVOKE_ACCESS,
                        grfInheritance: NO_INHERITANCE,
                        Trustee: TRUSTEE_W {
                            pMultipleTrustee: null_mut(),
                            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                            TrusteeForm: TRUSTEE_IS_SID,
                            TrusteeType: TRUSTEE_IS_UNKNOWN,
                            ptstrName: self.profile.sid() as *mut u16,
                        },
                    };

                    let mut new_dacl: *mut ACL = null_mut();
                    let err = SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl);
                    if err == ERROR_SUCCESS {
                        let _ = SetNamedSecurityInfoW(
                            path_wide.as_ptr(),
                            SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION,
                            null_mut(),
                            null_mut(),
                            new_dacl,
                            null_mut(),
                        );
                        if !new_dacl.is_null() {
                            LocalFree(new_dacl as _);
                        }
                    }
                    if !sd.is_null() {
                        LocalFree(sd as _);
                    }
                }
            }
        }
    }

    /// RAII wrapper around a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    struct JobObject {
        handle: OwnedHandle,
    }

    impl JobObject {
        fn create() -> Result<Self, SandboxError> {
            let raw = unsafe { CreateJobObjectW(null(), null()) };
            let handle = OwnedHandle::new(raw)
                .ok_or_else(|| SandboxError::SetupFailed(last_os_err("CreateJobObjectW failed")))?;

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    handle.raw(),
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == FALSE {
                return Err(SandboxError::SetupFailed(last_os_err(
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed",
                )));
            }

            Ok(Self { handle })
        }

        fn assign_process(&self, process: HANDLE) -> Result<(), SandboxError> {
            let ok = unsafe { AssignProcessToJobObject(self.handle.raw(), process) };
            if ok == FALSE {
                return Err(SandboxError::LaunchFailed(last_os_err(
                    "AssignProcessToJobObject failed",
                )));
            }
            Ok(())
        }

        fn terminate(&self) {
            unsafe {
                let _ = TerminateJobObject(self.handle.raw(), 1);
            }
        }
    }

    /// RAII wrapper around `LPPROC_THREAD_ATTRIBUTE_LIST`.
    struct ProcThreadAttributeList {
        _buf: Vec<usize>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    impl ProcThreadAttributeList {
        fn new(attribute_count: u32) -> Result<Self, SandboxError> {
            let mut byte_size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &mut byte_size);
            }
            if byte_size == 0 {
                return Err(SandboxError::SetupFailed(last_os_err(
                    "InitializeProcThreadAttributeList size query failed",
                )));
            }

            let word_count = byte_size.div_ceil(size_of::<usize>());
            let mut buf = vec![0usize; word_count];
            let ptr = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

            let ok =
                unsafe { InitializeProcThreadAttributeList(ptr, attribute_count, 0, &mut byte_size) };
            if ok == FALSE {
                return Err(SandboxError::SetupFailed(last_os_err(
                    "InitializeProcThreadAttributeList failed",
                )));
            }

            Ok(Self { _buf: buf, ptr })
        }

        fn update_security_capabilities(
            &mut self,
            caps: &mut SECURITY_CAPABILITIES,
        ) -> Result<(), SandboxError> {
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                    caps as *mut _ as *mut _,
                    size_of::<SECURITY_CAPABILITIES>(),
                    null_mut(),
                    null_mut(),
                )
            };
            if ok == FALSE {
                return Err(SandboxError::SetupFailed(last_os_err(
                    "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed",
                )));
            }
            Ok(())
        }

        fn update_handle_list(&mut self, handles: &mut [HANDLE]) -> Result<(), SandboxError> {
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_mut_ptr() as *mut _,
                    std::mem::size_of_val(handles),
                    null_mut(),
                    null_mut(),
                )
            };
            if ok == FALSE {
                return Err(SandboxError::SetupFailed(last_os_err(
                    "UpdateProcThreadAttribute(HANDLE_LIST) failed",
                )));
            }
            Ok(())
        }

        fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for ProcThreadAttributeList {
        fn drop(&mut self) {
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }

    fn create_pipe_pair() -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
        let mut sa: SECURITY_ATTRIBUTES = unsafe { zeroed() };
        sa.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
        sa.bInheritHandle = FALSE;

        let mut read_h: HANDLE = null_mut();
        let mut write_h: HANDLE = null_mut();
        let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
        if ok == FALSE {
            return Err(SandboxError::SetupFailed(last_os_err("CreatePipe failed")));
        }
        let read = OwnedHandle::new(read_h)
            .ok_or_else(|| SandboxError::SetupFailed("CreatePipe returned null read handle".into()))?;
        let write = OwnedHandle::new(write_h)
            .ok_or_else(|| SandboxError::SetupFailed("CreatePipe returned null write handle".into()))?;
        Ok((read, write))
    }

    fn set_inheritable(handle: &OwnedHandle) -> Result<(), SandboxError> {
        let ok = unsafe {
            SetHandleInformation(handle.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)
        };
        if ok == FALSE {
            return Err(SandboxError::SetupFailed(last_os_err(
                "SetHandleInformation(HANDLE_FLAG_INHERIT) failed",
            )));
        }
        Ok(())
    }

    /// First-class Windows sandbox backend enforcing AppContainer + scoped DACLs +
    /// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + Job Object (`KILL_ON_JOB_CLOSE`).
    #[derive(Debug, Default, Clone)]
    pub struct WindowsSandboxBackend;

    impl WindowsSandboxBackend {
        pub fn new() -> Self {
            Self
        }
    }

    #[async_trait]
    impl SandboxBackend for WindowsSandboxBackend {
        fn name(&self) -> &'static str {
            "windows-appcontainer"
        }

        fn capability(&self) -> SandboxCapability {
            SandboxCapability::Enforced {
                backend: self.name().to_string(),
            }
        }

        async fn run(
            &self,
            spec: &CommandSpec,
            kill_rx: watch::Receiver<bool>,
        ) -> Result<SandboxOutput, SandboxError> {
            if *kill_rx.borrow() {
                return Err(SandboxError::Killed);
            }

            // 1. Canonicalize all paths against cwd, then validate command line, cwd, and environment.
            let canonical_spec = spec.canonicalized()?;
            let mut cmdline_wide =
                build_windows_command_line(&canonical_spec.program, &canonical_spec.args)?;
            // Windows `CreateProcessW` with AppContainer requires `SystemRoot`, `LOCALAPPDATA`,
            // `TEMP`, and `TMP` to exist in the environment block (otherwise it fails with
            // ERROR_ENVVAR_NOT_FOUND = 203 when remapping AppContainer profile paths).
            // Populate safe, non-secret defaults only when absent from `env_allowlist`.
            let mut effective_env = canonical_spec.env_allowlist.clone();
            let has_key = |env: &[(String, String)], name: &str| {
                env.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
            };
            if !has_key(&effective_env, "SystemRoot") {
                let sys_root =
                    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
                effective_env.push(("SystemRoot".to_string(), sys_root));
            }
            for required in ["LOCALAPPDATA", "TEMP", "TMP"] {
                if !has_key(&effective_env, required) {
                    effective_env.push((required.to_string(), "C:\\Windows\\Temp".to_string()));
                }
            }
            let mut env_block = build_unicode_env_block(&effective_env)?;
            let program_wide = to_wide_null(canonical_spec.program.as_os_str())?;
            if !canonical_spec.cwd.exists() {
                return Err(SandboxError::SetupFailed(format!(
                    "working directory does not exist: {}",
                    canonical_spec.cwd.display()
                )));
            }
            let cwd_wide = to_wide_null(canonical_spec.cwd.as_os_str())?;

            // 2. Create ephemeral AppContainer profile (zero capabilities => outbound network blocked).
            let ac_name = build_appcontainer_name(&Uuid::new_v4());
            let profile = AppContainerProfile::create(&ac_name)?;

            // 3. Grant scoped DACLs to the AppContainer SID. Deduplicate & merge masks per path.
            let mut acl_plan: BTreeMap<PathBuf, u32> = BTreeMap::new();
            *acl_plan.entry(canonical_spec.cwd.clone()).or_insert(0) |= READ_ACCESS_MASK;
            for p in &canonical_spec.allowed_read_paths {
                *acl_plan.entry(p.clone()).or_insert(0) |= READ_ACCESS_MASK;
            }
            for p in &canonical_spec.allowed_write_paths {
                *acl_plan.entry(p.clone()).or_insert(0) |= WRITE_ACCESS_MASK;
            }

            let mut acl_guard = AclGrantGuard::new(&profile);
            for (path, mask) in &acl_plan {
                acl_guard.grant(path, *mask)?;
            }

            // 4. Create Job Object with KILL_ON_JOB_CLOSE.
            let job = Arc::new(JobObject::create()?);

            // 5-7. Create stdio pipes, populate STARTUPINFOEXW, spawn suspended in AppContainer,
            // assign to Job Object, and resume — all inside a synchronous scope so no raw Win32
            // pointers (`SECURITY_CAPABILITIES`, `STARTUPINFOEXW`, etc.) cross an `.await` point.
            let (process_handle, stdout_read, stderr_read) = {
                let (stdin_read, stdin_write) = create_pipe_pair()?;
                let (stdout_read, stdout_write) = create_pipe_pair()?;
                let (stderr_read, stderr_write) = create_pipe_pair()?;

                set_inheritable(&stdin_read)?;
                set_inheritable(&stdout_write)?;
                set_inheritable(&stderr_write)?;

                let mut sec_caps = SECURITY_CAPABILITIES {
                    AppContainerSid: profile.sid(),
                    Capabilities: null_mut(),
                    CapabilityCount: 0,
                    Reserved: 0,
                };
                let mut inheritable_handles =
                    [stdin_read.raw(), stdout_write.raw(), stderr_write.raw()];

                let mut attr_list = ProcThreadAttributeList::new(2)?;
                attr_list.update_security_capabilities(&mut sec_caps)?;
                attr_list.update_handle_list(&mut inheritable_handles)?;

                let mut startup_info: STARTUPINFOEXW = unsafe { zeroed() };
                startup_info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
                startup_info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                startup_info.StartupInfo.hStdInput = stdin_read.raw();
                startup_info.StartupInfo.hStdOutput = stdout_write.raw();
                startup_info.StartupInfo.hStdError = stderr_write.raw();
                startup_info.lpAttributeList = attr_list.as_mut_ptr();

                let mut proc_info: PROCESS_INFORMATION = unsafe { zeroed() };
                let creation_flags = EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW;

                let ok = unsafe {
                    CreateProcessW(
                        program_wide.as_ptr(),
                        cmdline_wide.as_mut_ptr(),
                        null(),
                        null(),
                        TRUE,
                        creation_flags,
                        env_block.as_mut_ptr() as *mut _,
                        cwd_wide.as_ptr(),
                        &startup_info.StartupInfo,
                        &mut proc_info,
                    )
                };

                if ok == FALSE {
                    return Err(SandboxError::LaunchFailed(last_os_err(
                        "CreateProcessW(AppContainer) failed",
                    )));
                }

                let process_handle = OwnedHandle::new(proc_info.hProcess).ok_or_else(|| {
                    SandboxError::LaunchFailed("CreateProcessW returned null process handle".into())
                })?;
                let thread_handle = OwnedHandle::new(proc_info.hThread).ok_or_else(|| {
                    SandboxError::LaunchFailed("CreateProcessW returned null thread handle".into())
                })?;

                // Close child pipe ends and parent stdin write end immediately so EOF propagates cleanly.
                drop(stdin_read);
                drop(stdin_write);
                drop(stdout_write);
                drop(stderr_write);

                // Assign suspended process to Job Object BEFORE resuming its main thread.
                if let Err(e) = job.assign_process(process_handle.raw()) {
                    unsafe {
                        let _ = TerminateProcess(process_handle.raw(), 1);
                    }
                    return Err(e);
                }

                let resume_res = unsafe { ResumeThread(thread_handle.raw()) };
                if resume_res == u32::MAX {
                    job.terminate();
                    return Err(SandboxError::LaunchFailed(last_os_err(
                        "ResumeThread failed",
                    )));
                }
                drop(thread_handle);

                (process_handle, stdout_read, stderr_read)
            };

            // 8. Drain stdout & stderr concurrently on blocking threads to avoid pipe deadlock.
            let stdout_file =
                unsafe { File::from_raw_handle(stdout_read.into_raw() as RawHandle) };
            let stderr_file =
                unsafe { File::from_raw_handle(stderr_read.into_raw() as RawHandle) };

            let stdout_task = tokio::task::spawn_blocking(move || {
                crate::types::read_std_bounded(
                    stdout_file,
                    "stdout",
                    crate::types::MAX_SANDBOX_OUTPUT_BYTES,
                )
            });
            let stderr_task = tokio::task::spawn_blocking(move || {
                crate::types::read_std_bounded(
                    stderr_file,
                    "stderr",
                    crate::types::MAX_SANDBOX_OUTPUT_BYTES,
                )
            });

            // 9. Wait for process exit, kill_rx, or timeout.
            let wait_task = tokio::task::spawn_blocking(move || {
                unsafe {
                    WaitForSingleObject(process_handle.raw(), INFINITE);
                }
                let mut exit_code: u32 = 1;
                unsafe {
                    GetExitCodeProcess(process_handle.raw(), &mut exit_code);
                }
                exit_code as i32
            });

            let timeout_fut = async {
                if spec.timeout_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(spec.timeout_ms)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            tokio::pin!(wait_task);

            let exit_code = tokio::select! {
                res = &mut wait_task => {
                    let code = res.map_err(|e| SandboxError::LaunchFailed(format!("wait task join failed: {e}")))?;
                    // Ensure no orphaned child processes remain in the job object.
                    job.terminate();
                    code
                }
                _ = wait_for_kill(kill_rx) => {
                    job.terminate();
                    let _ = wait_task.await;
                    crate::types::reap_output_task(stdout_task).await;
                    crate::types::reap_output_task(stderr_task).await;
                    return Err(SandboxError::Killed);
                }
                _ = timeout_fut => {
                    job.terminate();
                    let _ = wait_task.await;
                    crate::types::reap_output_task(stdout_task).await;
                    crate::types::reap_output_task(stderr_task).await;
                    return Err(SandboxError::Timeout);
                }
            };

            let stdout = stdout_task.await.unwrap_or_default();
            let stderr = stderr_task.await.unwrap_or_default();

            // Explicitly keep acl_guard and profile alive until all job processes are gone.
            drop(acl_guard);
            drop(profile);

            Ok(SandboxOutput {
                exit_code,
                stdout,
                stderr,
                killed: false,
                sandbox_backend: self.name().to_string(),
            })
        }
    }
}

#[cfg(windows)]
pub use win_impl::WindowsSandboxBackend;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn windows_arg_quoting_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote_windows_arg("C:\\my path\\"), "\"C:\\my path\\\\\"");
    }

    #[test]
    fn windows_command_line_rejects_nul_bytes() {
        let err = build_windows_command_line(
            &PathBuf::from("C:\\Windows\\System32\\cmd.exe"),
            &["bad\0arg".into()],
        )
        .unwrap_err();
        assert!(matches!(err, SandboxError::SetupFailed(_)));
    }

    #[test]
    fn unicode_env_block_sorts_case_insensitively_and_double_null_terminates() {
        let block = build_unicode_env_block(&[
            ("z_var".into(), "2".into()),
            ("A_VAR".into(), "1".into()),
        ])
        .unwrap();
        let decoded = String::from_utf16(&block).unwrap();
        assert_eq!(decoded, "A_VAR=1\0z_var=2\0\0");
    }

    #[test]
    fn unicode_env_block_empty_is_double_null() {
        let block = build_unicode_env_block(&[]).unwrap();
        assert_eq!(block, vec![0u16, 0u16]);
    }

    #[test]
    fn unicode_env_block_rejects_invalid_keys() {
        assert!(build_unicode_env_block(&[("".into(), "v".into())]).is_err());
        assert!(build_unicode_env_block(&[("A=B".into(), "v".into())]).is_err());
        assert!(build_unicode_env_block(&[("A".into(), "v\0".into())]).is_err());
    }

    #[test]
    fn appcontainer_name_within_length_limit() {
        let name = build_appcontainer_name(&Uuid::new_v4());
        assert!(name.len() <= 64);
        assert!(name.starts_with("nirmata.sandbox."));
    }
}

#[cfg(all(test, windows))]
mod windows_live_tests {
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use tempfile::TempDir;

    use super::WindowsSandboxBackend;
    use crate::types::{
        CommandSpec, KillHandle, NetworkMode, SandboxBackend, SandboxCapability, SandboxError,
    };

    fn cmd_exe() -> PathBuf {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        PathBuf::from(sys_root).join("System32").join("cmd.exe")
    }

    fn curl_exe() -> PathBuf {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        PathBuf::from(sys_root).join("System32").join("curl.exe")
    }

    fn base_env() -> Vec<(String, String)> {
        vec![("NIRMATA_ALLOWED_VAR".to_string(), "ok_value".to_string())]
    }

    #[tokio::test]
    async fn windows_sandbox_runs_echo_and_enforces_env_allowlist() {
        let backend = WindowsSandboxBackend::new();
        assert_eq!(
            backend.capability(),
            SandboxCapability::Enforced {
                backend: "windows-appcontainer".to_string(),
            }
        );

        let workspace = TempDir::new().unwrap();
        let kill = KillHandle::new();

        // Set a host env var that MUST NOT leak into the sandboxed process.
        let spec = CommandSpec {
            program: cmd_exe(),
            args: vec![
                "/c".into(),
                "echo hello_nirmata & echo ALLOWED=%NIRMATA_ALLOWED_VAR% & echo USERPROFILE=%USERPROFILE%".into(),
            ],
            cwd: workspace.path().to_path_buf(),
            allowed_read_paths: vec![workspace.path().to_path_buf()],
            allowed_write_paths: vec![],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 10_000,
        };

        let out = backend.run(&spec, kill.subscribe()).await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code, 0,
            "expected exit 0; stdout={stdout:?}, stderr={stderr:?}"
        );
        assert_eq!(out.sandbox_backend, "windows-appcontainer");
        assert!(!out.killed);
        assert!(stdout.contains("hello_nirmata"), "stdout={stdout:?}");
        assert!(stdout.contains("ALLOWED=ok_value"), "stdout={stdout:?}");
        // USERPROFILE was not in env_allowlist, so cmd.exe leaves %USERPROFILE% unexpanded.
        assert!(
            stdout.contains("USERPROFILE=%USERPROFILE%"),
            "host env leaked into sandbox! stdout={stdout:?}"
        );
    }

    #[tokio::test]
    async fn windows_sandbox_blocks_read_outside_allowed_paths() {
        let backend = WindowsSandboxBackend::new();
        let allowed_dir = TempDir::new().unwrap();
        let secret_dir = TempDir::new().unwrap();

        let allowed_file = allowed_dir.path().join("public.txt");
        let secret_file = secret_dir.path().join("secret.txt");
        std::fs::write(&allowed_file, "PUBLIC_DATA_123").unwrap();
        std::fs::write(&secret_file, "TOP_SECRET_999").unwrap();

        let kill = KillHandle::new();

        // 1. Reading inside allowed_read_paths succeeds.
        let spec_ok = CommandSpec {
            program: cmd_exe(),
            args: vec!["/c".into(), "type".into(), allowed_file.to_string_lossy().into_owned()],
            cwd: allowed_dir.path().to_path_buf(),
            allowed_read_paths: vec![allowed_dir.path().to_path_buf()],
            allowed_write_paths: vec![],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 10_000,
        };
        let out_ok = backend.run(&spec_ok, kill.subscribe()).await.unwrap();
        assert_eq!(out_ok.exit_code, 0);
        assert!(String::from_utf8_lossy(&out_ok.stdout).contains("PUBLIC_DATA_123"));

        // 2. Reading outside allowed_read_paths MUST fail with Access Denied.
        let spec_denied = CommandSpec {
            program: cmd_exe(),
            args: vec!["/c".into(), "type".into(), secret_file.to_string_lossy().into_owned()],
            cwd: allowed_dir.path().to_path_buf(),
            allowed_read_paths: vec![allowed_dir.path().to_path_buf()],
            allowed_write_paths: vec![],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 10_000,
        };
        let out_denied = backend.run(&spec_denied, kill.subscribe()).await.unwrap();
        let stdout = String::from_utf8_lossy(&out_denied.stdout);
        let stderr = String::from_utf8_lossy(&out_denied.stderr);
        assert_ne!(
            out_denied.exit_code, 0,
            "expected read outside allowed_read_paths to fail! stdout={stdout:?}, stderr={stderr:?}"
        );
        assert!(
            stderr.to_ascii_lowercase().contains("denied"),
            "expected Access Denied error, got stderr={stderr:?}"
        );
        assert!(
            !stdout.contains("TOP_SECRET_999"),
            "secret content leaked! stdout={stdout:?}"
        );
    }

    #[tokio::test]
    async fn windows_sandbox_blocks_write_outside_allowed_paths_and_allows_inside() {
        let backend = WindowsSandboxBackend::new();
        let read_only_dir = TempDir::new().unwrap();
        let writable_dir = TempDir::new().unwrap();

        let forbidden_target = read_only_dir.path().join("pwned.txt");
        let allowed_target = writable_dir.path().join("created.txt");
        let kill = KillHandle::new();

        // 1. Writing into read_only_dir (not in allowed_write_paths) MUST fail with Access Denied.
        let spec_denied = CommandSpec {
            program: cmd_exe(),
            args: vec![
                "/c".into(),
                format!("echo hacked > {}", forbidden_target.display()),
            ],
            cwd: read_only_dir.path().to_path_buf(),
            allowed_read_paths: vec![read_only_dir.path().to_path_buf()],
            allowed_write_paths: vec![writable_dir.path().to_path_buf()],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 10_000,
        };
        let out_denied = backend.run(&spec_denied, kill.subscribe()).await.unwrap();
        let denied_stderr = String::from_utf8_lossy(&out_denied.stderr);
        assert_ne!(
            out_denied.exit_code, 0,
            "expected write to read-only dir to fail; stderr={denied_stderr:?}"
        );
        assert!(
            denied_stderr.to_ascii_lowercase().contains("denied"),
            "expected Access Denied error, got stderr={denied_stderr:?}"
        );
        assert!(
            !forbidden_target.exists(),
            "file should NOT have been created outside allowed_write_paths"
        );

        // 2. Writing into allowed_write_paths MUST succeed.
        let spec_ok = CommandSpec {
            program: cmd_exe(),
            args: vec![
                "/c".into(),
                format!("echo allowed_write > {}", allowed_target.display()),
            ],
            cwd: read_only_dir.path().to_path_buf(),
            allowed_read_paths: vec![read_only_dir.path().to_path_buf()],
            allowed_write_paths: vec![writable_dir.path().to_path_buf()],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 10_000,
        };
        let out_ok = backend.run(&spec_ok, kill.subscribe()).await.unwrap();
        assert_eq!(
            out_ok.exit_code, 0,
            "expected write to allowed_write_paths to succeed; stderr={:?}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        let written = std::fs::read_to_string(&allowed_target).unwrap();
        assert!(written.contains("allowed_write"));
    }

    #[tokio::test]
    async fn windows_sandbox_blocks_outbound_network_when_disabled() {
        let backend = WindowsSandboxBackend::new();
        let workspace = TempDir::new().unwrap();
        let kill = KillHandle::new();

        // Attempt a direct outbound TCP connection via System32\curl.exe inside AppContainer
        // (zero capabilities => kernel blocks socket/connect with WSAEACCES / failure).
        let spec = CommandSpec {
            program: curl_exe(),
            args: vec![
                "-sS".into(),
                "--max-time".into(),
                "3".into(),
                "http://1.1.1.1".into(),
            ],
            cwd: workspace.path().to_path_buf(),
            allowed_read_paths: vec![workspace.path().to_path_buf()],
            allowed_write_paths: vec![],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 10_000,
        };

        let out = backend.run(&spec, kill.subscribe()).await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(
            out.exit_code, 0,
            "expected outbound network to be blocked in AppContainer! stdout={stdout:?}, stderr={stderr:?}"
        );
    }

    #[tokio::test]
    async fn windows_sandbox_kill_handle_terminates_process_tree() {
        let backend = WindowsSandboxBackend::new();
        let workspace = TempDir::new().unwrap();
        let kill = KillHandle::new();

        // Spawn a cmd.exe that launches a background child cmd.exe (inheriting stdout)
        // in a long loop, while the parent also loops. Neither touches the network.
        // Because the background child inherits the stdout pipe, `run()` can only finish
        // promptly if `TerminateJobObject` kills the ENTIRE process tree.
        let spec = CommandSpec {
            program: cmd_exe(),
            args: vec![
                "/c".into(),
                "start /b C:\\Windows\\System32\\cmd.exe /c for /L %i in (1,1,99999999) do @rem & for /L %i in (1,1,99999999) do @rem".into(),
            ],
            cwd: workspace.path().to_path_buf(),
            allowed_read_paths: vec![workspace.path().to_path_buf()],
            allowed_write_paths: vec![],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 60_000,
        };

        let kill_clone = kill.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            kill_clone.kill();
        });

        let start = Instant::now();
        let err = backend.run(&spec, kill.subscribe()).await.unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            matches!(err, SandboxError::Killed),
            "expected SandboxError::Killed, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "kill took too long ({elapsed:?}), child process tree may not have been terminated promptly"
        );
    }

    #[tokio::test]
    async fn windows_sandbox_enforces_timeout() {
        let backend = WindowsSandboxBackend::new();
        let workspace = TempDir::new().unwrap();
        let kill = KillHandle::new();

        let spec = CommandSpec {
            program: cmd_exe(),
            args: vec![
                "/c".into(),
                "for /L %i in (1,1,99999999) do @rem".into(),
            ],
            cwd: workspace.path().to_path_buf(),
            allowed_read_paths: vec![workspace.path().to_path_buf()],
            allowed_write_paths: vec![],
            env_allowlist: base_env(),
            network: NetworkMode::Disabled,
            timeout_ms: 300,
        };

        let start = Instant::now();
        let err = backend.run(&spec, kill.subscribe()).await.unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            matches!(err, SandboxError::Timeout),
            "expected SandboxError::Timeout, got {err:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "timeout took too long: {elapsed:?}");
    }
}
