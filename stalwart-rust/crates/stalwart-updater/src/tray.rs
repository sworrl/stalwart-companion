use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

pub(crate) const MAIN_WINDOW_TITLE: &str = "Stalwart Corset · Installer & Updater";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    OpenWindow,
    LaunchCorset,
    CheckUpdates,
    ToggleWindowsStartup,
    ExitApp,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrayRegistrationInfo {
    pub hwnd: usize,
    pub hicon: usize,
    pub nim_add_ok: bool,
    pub last_error: u32,
    pub shell_tray_found: bool,
}

#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: usize,
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(
                    self.handle as windows_sys::Win32::Foundation::HANDLE,
                );
            }
        }
    }
}

pub enum SingleInstanceResult {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub fn acquire_single_instance(wake_existing_window: bool) -> SingleInstanceResult {
    #[cfg(windows)]
    {
        win_tray::acquire_single_instance(wake_existing_window)
    }
    #[cfg(not(windows))]
    {
        let _ = wake_existing_window;
        SingleInstanceResult::Primary(SingleInstanceGuard)
    }
}

pub fn verify_tray_registration(install_dir: &Path) -> Result<TrayRegistrationInfo, String> {
    #[cfg(windows)]
    {
        win_tray::verify_tray_registration(install_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = install_dir;
        Ok(TrayRegistrationInfo {
            hwnd: 1,
            hicon: 1,
            nim_add_ok: true,
            last_error: 0,
            shell_tray_found: true,
        })
    }
}

pub fn is_windows_startup_enabled() -> bool {
    #[cfg(windows)]
    {
        win_tray::is_windows_startup_enabled()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn set_windows_startup_enabled(enable: bool, install_dir: &Path) -> Result<String, String> {
    #[cfg(windows)]
    {
        win_tray::set_windows_startup_enabled(enable, install_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (enable, install_dir);
        Ok("Startup toggle only applies on Windows.".into())
    }
}

pub fn notify_balloon_hwnd(hwnd: usize, title: &str, body: &str) {
    #[cfg(windows)]
    win_tray::update_balloon(hwnd, title, body);
    #[cfg(not(windows))]
    let _ = (hwnd, title, body);
}

pub fn restore_main_window() {
    #[cfg(windows)]
    unsafe {
        win_tray::show_main_launcher_window();
    }
}

pub struct TrayController {
    rx: Receiver<TrayEvent>,
    info: Arc<Mutex<TrayRegistrationInfo>>,
    #[cfg(windows)]
    hwnd: usize,
}

impl TrayController {
    pub fn hwnd(&self) -> usize {
        #[cfg(windows)]
        {
            self.hwnd
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    pub fn poll(&self) -> Vec<TrayEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }

    pub fn info(&self) -> TrayRegistrationInfo {
        *self.info.lock().unwrap()
    }

    pub fn notify_balloon(&self, title: &str, body: &str) {
        notify_balloon_hwnd(self.hwnd(), title, body);
    }

    pub fn shutdown(&self) {
        #[cfg(windows)]
        win_tray::shutdown_tray_window(self.hwnd);
    }
}

pub fn start_tray(repaint_ctx: egui::Context, install_dir: PathBuf, port: u16) -> TrayController {
    let (tx, rx) = mpsc::channel();
    let info = Arc::new(Mutex::new(TrayRegistrationInfo::default()));
    #[cfg(windows)]
    {
        let hwnd = win_tray::spawn_tray_thread(tx, repaint_ctx, install_dir, port, info.clone());
        TrayController { rx, info, hwnd }
    }
    #[cfg(not(windows))]
    {
        let _ = (tx, repaint_ctx, install_dir, port);
        TrayController { rx, info }
    }
}

#[cfg(windows)]
mod win_tray {
    use super::{SingleInstanceGuard, SingleInstanceResult, TrayEvent, TrayRegistrationInfo, MAIN_WINDOW_TITLE};
    use crate::launch_installed_corset;
    use stalwart_core::configure_hidden_std;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{mpsc, Arc, Mutex, OnceLock};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const EMBEDDED_TRAY_ICO: &[u8] =
        include_bytes!("../../../../corset-ui/assets/stalwart-corset.ico");

    const TRAY_CLASS_NAME: &str = "StalwartCorsetUpdaterTrayWnd";
    const SINGLETON_MUTEX_NAME: &str = "Local\\StalwartCorsetUpdaterSingleton";
    const RUN_KEY_PATH: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE_NAME: &str = "StalwartCorsetUpdater";

    const WM_TRAY_CALLBACK: u32 = WM_APP + 42;
    const WM_WAKE_SHOW_WINDOW: u32 = WM_APP + 43;
    const NIN_BALLOONUSERCLICK_CODE: u32 = 0x0405;
    const CMD_OPEN: usize = 1001;
    const CMD_LAUNCH: usize = 1002;
    const CMD_CHECK: usize = 1003;
    const CMD_EXIT: usize = 1004;
    const CMD_TOGGLE_STARTUP: usize = 1005;

    struct TrayCtx {
        tx: mpsc::Sender<TrayEvent>,
        repaint: egui::Context,
        install_dir: PathBuf,
        port: u16,
    }

    static TRAY_CTX: OnceLock<TrayCtx> = OnceLock::new();
    static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);
    static TRAY_ICON_HANDLE: Mutex<usize> = Mutex::new(0);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn copy_wide(dst: &mut [u16], s: &str) {
        let mut idx = 0usize;
        for u in s.encode_utf16() {
            if idx + 1 >= dst.len() {
                break;
            }
            dst[idx] = u;
            idx += 1;
        }
        if idx < dst.len() {
            dst[idx] = 0;
        }
    }

    fn resolve_tray_ico_path(install_dir: &Path) -> Option<PathBuf> {
        for cand in [
            install_dir.join("stalwart-corset.ico"),
            install_dir.join("corset-v2.ico"),
            install_dir.join("corset.ico"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        let temp_ico = std::env::temp_dir().join("stalwart-corset-tray.ico");
        if !temp_ico.is_file() {
            let _ = fs::write(&temp_ico, EMBEDDED_TRAY_ICO);
        }
        temp_ico.is_file().then_some(temp_ico)
    }

    unsafe fn load_tray_icon(
        hinst: windows_sys::Win32::Foundation::HMODULE,
        install_dir: &Path,
    ) -> HICON {
        let cx = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy = GetSystemMetrics(SM_CYSMICON).max(16);
        let mut hicon: HICON = ptr::null_mut();
        if let Some(ico_path) = resolve_tray_ico_path(install_dir) {
            let path_w = wide(&ico_path.to_string_lossy());
            hicon = LoadImageW(
                ptr::null_mut(),
                path_w.as_ptr(),
                IMAGE_ICON,
                cx,
                cy,
                LR_LOADFROMFILE | LR_DEFAULTCOLOR,
            ) as HICON;
        }
        if hicon.is_null() {
            hicon = LoadImageW(
                hinst,
                1 as *const u16,
                IMAGE_ICON,
                cx,
                cy,
                LR_DEFAULTCOLOR,
            ) as HICON;
        }
        if hicon.is_null() {
            hicon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
        }
        hicon
    }

    unsafe fn add_tray_icon(hwnd: HWND, hicon: HICON) -> (bool, u32, bool) {
        let shell_tray = FindWindowW(wide("Shell_TrayWnd").as_ptr(), ptr::null());
        let shell_tray_found = !shell_tray.is_null();
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = hicon;
        copy_wide(&mut nid.szTip, "Stalwart Corset Launcher & Updater");

        for _ in 0..3 {
            let ok = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
            let err = GetLastError();
            if ok {
                return (true, 0, shell_tray_found);
            }
            if !shell_tray_found {
                return (false, err, false);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        (false, GetLastError(), shell_tray_found)
    }

    unsafe fn delete_tray_icon(hwnd: HWND) {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }

    pub(super) unsafe fn show_main_launcher_window() {
        let title_w = wide(MAIN_WINDOW_TITLE);
        let w = FindWindowW(ptr::null(), title_w.as_ptr());
        if !w.is_null() {
            ShowWindow(w, SW_SHOW);
            ShowWindow(w, SW_RESTORE);
            SetForegroundWindow(w);
        }
    }

    pub fn is_windows_startup_enabled() -> bool {
        let mut cmd = Command::new("reg.exe");
        cmd.args(["query", RUN_KEY_PATH, "/v", RUN_VALUE_NAME]);
        configure_hidden_std(&mut cmd);
        cmd.output().map(|o| o.status.success()).unwrap_or(false)
    }

    pub fn set_windows_startup_enabled(enable: bool, install_dir: &Path) -> Result<String, String> {
        if enable {
            let installed_exe = install_dir.join("Stalwart-Corset-Updater.exe");
            let exe = if installed_exe.is_file() {
                installed_exe
            } else {
                std::env::current_exe().map_err(|e| e.to_string())?
            };
            let val = format!("\"{}\" --tray", exe.display());
            let mut cmd = Command::new("reg.exe");
            cmd.args([
                "add",
                RUN_KEY_PATH,
                "/v",
                RUN_VALUE_NAME,
                "/t",
                "REG_SZ",
                "/d",
                &val,
                "/f",
            ]);
            configure_hidden_std(&mut cmd);
            let out = cmd.output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok("Enabled Start Launcher with Windows (--tray)".into())
        } else {
            let mut cmd = Command::new("reg.exe");
            cmd.args(["delete", RUN_KEY_PATH, "/v", RUN_VALUE_NAME, "/f"]);
            configure_hidden_std(&mut cmd);
            let _ = cmd.output();
            Ok("Disabled Start Launcher with Windows".into())
        }
    }

    pub fn acquire_single_instance(wake_existing_window: bool) -> SingleInstanceResult {
        unsafe {
            let name = wide(SINGLETON_MUTEX_NAME);
            let handle = CreateMutexW(ptr::null(), 0, name.as_ptr());
            let err = GetLastError();
            if !handle.is_null() && err == ERROR_ALREADY_EXISTS {
                if wake_existing_window {
                    let cls = wide(TRAY_CLASS_NAME);
                    let existing = FindWindowW(cls.as_ptr(), ptr::null());
                    if !existing.is_null() {
                        PostMessageW(existing, WM_WAKE_SHOW_WINDOW, 0, 0);
                    } else {
                        show_main_launcher_window();
                    }
                }
                CloseHandle(handle);
                return SingleInstanceResult::AlreadyRunning;
            }
            SingleInstanceResult::Primary(SingleInstanceGuard {
                handle: handle as usize,
            })
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let tb_msg = TASKBAR_CREATED_MSG.load(Ordering::Relaxed);
        if tb_msg != 0 && msg == tb_msg {
            let hicon = *TRAY_ICON_HANDLE.lock().unwrap() as HICON;
            if !hicon.is_null() {
                let _ = add_tray_icon(hwnd, hicon);
            }
            return 0;
        }

        match msg {
            WM_WAKE_SHOW_WINDOW => {
                show_main_launcher_window();
                if let Some(c) = TRAY_CTX.get() {
                    let _ = c.tx.send(TrayEvent::OpenWindow);
                    c.repaint.request_repaint();
                }
                0
            }
            WM_TRAY_CALLBACK => {
                let ev_code = (lparam as u32) & 0xFFFF;
                if ev_code == WM_LBUTTONUP
                    || ev_code == WM_LBUTTONDBLCLK
                    || ev_code == NIN_BALLOONUSERCLICK_CODE
                {
                    show_main_launcher_window();
                    if let Some(c) = TRAY_CTX.get() {
                        let _ = c.tx.send(TrayEvent::OpenWindow);
                        c.repaint.request_repaint();
                    }
                } else if ev_code == WM_RBUTTONUP || ev_code == WM_CONTEXTMENU {
                    let hmenu = CreatePopupMenu();
                    let open_w = wide("Open Stalwart Corset Launcher");
                    let launch_w = wide("Launch Stalwart Corset");
                    let check_w = wide("Check for Updates Now");
                    let startup_w = wide("Start Launcher with Windows");
                    let exit_w = wide("Exit Launcher");
                    let startup_flags = MF_STRING
                        | if is_windows_startup_enabled() {
                            MF_CHECKED
                        } else {
                            MF_UNCHECKED
                        };
                    AppendMenuW(hmenu, MF_STRING, CMD_OPEN, open_w.as_ptr());
                    AppendMenuW(hmenu, MF_STRING, CMD_LAUNCH, launch_w.as_ptr());
                    AppendMenuW(hmenu, MF_STRING, CMD_CHECK, check_w.as_ptr());
                    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
                    AppendMenuW(hmenu, startup_flags, CMD_TOGGLE_STARTUP, startup_w.as_ptr());
                    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
                    AppendMenuW(hmenu, MF_STRING, CMD_EXIT, exit_w.as_ptr());
                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    TrackPopupMenu(
                        hmenu,
                        TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        ptr::null(),
                    );
                    PostMessageW(hwnd, WM_NULL, 0, 0);
                    DestroyMenu(hmenu);
                }
                0
            }
            WM_COMMAND => {
                let id = (wparam as usize) & 0xFFFF;
                match id {
                    CMD_OPEN => {
                        show_main_launcher_window();
                        if let Some(c) = TRAY_CTX.get() {
                            let _ = c.tx.send(TrayEvent::OpenWindow);
                            c.repaint.request_repaint();
                        }
                    }
                    CMD_LAUNCH => {
                        if let Some(c) = TRAY_CTX.get() {
                            launch_installed_corset(&c.install_dir, c.port);
                            let _ = c.tx.send(TrayEvent::LaunchCorset);
                            c.repaint.request_repaint();
                        }
                    }
                    CMD_CHECK => {
                        if let Some(c) = TRAY_CTX.get() {
                            let _ = c.tx.send(TrayEvent::CheckUpdates);
                            c.repaint.request_repaint();
                        }
                    }
                    CMD_TOGGLE_STARTUP => {
                        if let Some(c) = TRAY_CTX.get() {
                            let _ = c.tx.send(TrayEvent::ToggleWindowsStartup);
                            c.repaint.request_repaint();
                        }
                    }
                    CMD_EXIT => {
                        delete_tray_icon(hwnd);
                        if let Some(c) = TRAY_CTX.get() {
                            let _ = c.tx.send(TrayEvent::ExitApp);
                            c.repaint.request_repaint();
                        }
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                0
            }
            WM_CLOSE => {
                delete_tray_icon(hwnd);
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                delete_tray_icon(hwnd);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn register_tray_class(hinst: windows_sys::Win32::Foundation::HMODULE, hicon: HICON) {
        let class_name = wide(TRAY_CLASS_NAME);
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: hicon,
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);
    }

    pub fn spawn_tray_thread(
        tx: mpsc::Sender<TrayEvent>,
        repaint: egui::Context,
        install_dir: PathBuf,
        port: u16,
        info_out: Arc<Mutex<TrayRegistrationInfo>>,
    ) -> usize {
        let _ = TRAY_CTX.set(TrayCtx {
            tx,
            repaint,
            install_dir: install_dir.clone(),
            port,
        });
        let (hwnd_tx, hwnd_rx) = mpsc::channel::<usize>();

        std::thread::spawn(move || unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let hicon = load_tray_icon(hinst, &install_dir);
            *TRAY_ICON_HANDLE.lock().unwrap() = hicon as usize;
            let tb = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
            TASKBAR_CREATED_MSG.store(tb, Ordering::Relaxed);

            register_tray_class(hinst, hicon);
            let class_name = wide(TRAY_CLASS_NAME);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null(),
            );
            if hwnd.is_null() {
                let err = GetLastError();
                *info_out.lock().unwrap() = TrayRegistrationInfo {
                    hwnd: 0,
                    hicon: hicon as usize,
                    nim_add_ok: false,
                    last_error: err,
                    shell_tray_found: false,
                };
                let _ = hwnd_tx.send(0);
                return;
            }

            let (ok, err, shell_tray_found) = add_tray_icon(hwnd, hicon);
            *info_out.lock().unwrap() = TrayRegistrationInfo {
                hwnd: hwnd as usize,
                hicon: hicon as usize,
                nim_add_ok: ok,
                last_error: err,
                shell_tray_found,
            };
            let _ = hwnd_tx.send(hwnd as usize);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });

        hwnd_rx.recv().unwrap_or(0)
    }

    pub fn verify_tray_registration(install_dir: &Path) -> Result<TrayRegistrationInfo, String> {
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let hicon = load_tray_icon(hinst, install_dir);
            if hicon.is_null() {
                return Err("LoadImageW/LoadIconW returned NULL icon handle".into());
            }
            register_tray_class(hinst, hicon);
            let class_name = wide(TRAY_CLASS_NAME);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wide("StalwartCorsetVerifyTray").as_ptr(),
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null(),
            );
            if hwnd.is_null() {
                return Err(format!("CreateWindowExW failed (err={})", GetLastError()));
            }
            let (ok, err, shell_tray_found) = add_tray_icon(hwnd, hicon);
            delete_tray_icon(hwnd);
            DestroyWindow(hwnd);
            let info = TrayRegistrationInfo {
                hwnd: hwnd as usize,
                hicon: hicon as usize,
                nim_add_ok: ok,
                last_error: err,
                shell_tray_found,
            };
            if shell_tray_found && !ok {
                return Err(format!("Shell_NotifyIconW(NIM_ADD) failed (err={err})"));
            }
            Ok(info)
        }
    }

    pub fn shutdown_tray_window(hwnd_val: usize) {
        if hwnd_val == 0 {
            return;
        }
        unsafe {
            let hwnd = hwnd_val as HWND;
            delete_tray_icon(hwnd);
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }

    pub fn update_balloon(hwnd_val: usize, title: &str, body: &str) {
        if hwnd_val == 0 {
            return;
        }
        unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd_val as HWND;
            nid.uID = 1;
            nid.uFlags = NIF_INFO | NIF_TIP;
            nid.dwInfoFlags = NIIF_INFO;
            copy_wide(&mut nid.szTip, &format!("Stalwart Corset - {title}"));
            copy_wide(&mut nid.szInfoTitle, title);
            copy_wide(&mut nid.szInfo, body);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
}
