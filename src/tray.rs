use crate::{
    config::{Config, LogLevel, Paths},
    engine::{self, Action, Options, Status},
    platform::wide,
};
use anyhow::{Context, Result, bail};
use std::{
    cell::{Cell, RefCell},
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io,
    path::Path,
    process::Command,
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex,
        mpsc::{self, Sender},
    },
    thread::{self, JoinHandle},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM,
        LRESULT, POINT, WPARAM,
    },
    System::{
        Console::{ATTACH_PARENT_PROCESS, AttachConsole, SetConsoleCtrlHandler},
        LibraryLoader::GetModuleHandleW,
        Threading::{CreateMutexW, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    },
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
            NIM_MODIFY, NIM_SETVERSION, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::*,
    },
};

const TRAY: u32 = WM_APP + 1;
const APPLY: u32 = WM_APP + 2;
const DONE: u32 = WM_APP + 3;
const MENU_STATUS: usize = 10;
const RECONNECT: usize = 11;
const CONFIG: usize = 12;
const LOG: usize = 13;
const EXIT: usize = 14;

fn class_name(folder: &Path) -> Vec<u16> {
    let mut hasher = DefaultHasher::new();
    folder.to_string_lossy().to_lowercase().hash(&mut hasher);
    wide(format!("MentoHUST.Portable.{:016x}", hasher.finish()))
}

pub fn is_running(folder: &Path) -> bool {
    unsafe { !FindWindowW(class_name(folder).as_ptr(), null()).is_null() }
}

pub fn apply_or_start(folder: &Path, args: &[&std::ffi::OsStr]) -> Result<()> {
    let window = unsafe { FindWindowW(class_name(folder).as_ptr(), null()) };
    if !window.is_null() {
        if !args.is_empty() {
            bail!("请先从托盘退出正在运行的守护程序，再开始试运行");
        }
        let mut applied = 0;
        if unsafe { SendMessageTimeoutW(window, APPLY, 0, 0, SMTO_ABORTIFHUNG, 2000, &mut applied) }
            == 0
        {
            return Err(io::Error::last_os_error()).context("无法通知守护程序，请确认两者权限相同");
        }
        if applied == 0 {
            bail!("守护程序未接受配置（可能正在退出），当前连接保持不变");
        }
    } else {
        let mut process = Command::new(folder.join("core.exe"));
        if args.is_empty() {
            process.arg("--apply");
        }
        process.args(args).spawn().context("无法启动 core.exe")?;
    }
    Ok(())
}

pub fn stop_for_driver_change(folder: &Path) -> Result<()> {
    let window = unsafe { FindWindowW(class_name(folder).as_ptr(), null()) };
    if window.is_null() {
        return Ok(());
    }
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(window, &mut pid);
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return Err(io::Error::last_os_error()).context("没能打开后台进程");
        }
        let _process = Handle(process);
        if PostMessageW(window, WM_CLOSE, 0, 0) == 0 {
            return Err(io::Error::last_os_error()).context("没能请后台退出");
        }
        if WaitForSingleObject(process, 5_000) != 0 {
            bail!("后台还没退出。请从托盘退出 FuckNet，再试一次。");
        }
    }
    Ok(())
}

struct Tray {
    paths: Paths,
    status: Status,
    actions: Sender<Action>,
    worker: RefCell<Option<JoinHandle<Result<()>>>>,
    error: RefCell<Option<anyhow::Error>>,
    stopping: Cell<bool>,
    trial: bool,
    taskbar_created: u32,
    icon: TrayIcon,
    startup_notice: Cell<Option<(&'static str, &'static str)>>,
    last_notice: Cell<Option<(&'static str, &'static str)>>,
    icon_failures: Cell<u8>,
    icon_error: Cell<u32>,
}

impl Tray {
    fn stop(&self) {
        self.stopping.set(true);
        let _ = self.actions.send(Action::Stop);
    }

    fn status(&self) -> String {
        if self.stopping.get() {
            return "正在退出…".into();
        }
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn join(&self) {
        if let Some(worker) = self.worker.borrow_mut().take() {
            let result = worker
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("认证工作线程异常退出")));
            if let Err(error) = result {
                *self.error.borrow_mut() = Some(error);
            }
        }
    }

    fn notify(&self, hwnd: HWND, message: u32) -> bool {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: if message == NIM_MODIFY {
                NIF_TIP | NIF_SHOWTIP
            } else {
                NIF_ICON | NIF_MESSAGE | NIF_TIP
            },
            uCallbackMessage: TRAY,
            hIcon: if self.icon.0.is_null() {
                unsafe { LoadIconW(null_mut(), IDI_APPLICATION) }
            } else {
                self.icon.0
            },
            ..Default::default()
        };
        for (slot, value) in data
            .szTip
            .iter_mut()
            .take(127)
            .zip(wide(format!("FuckNet · {}", self.status())))
        {
            *slot = value;
        }
        unsafe {
            if Shell_NotifyIconW(message, &data) == 0 {
                if message != NIM_ADD {
                    return false;
                }
                data.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
                if Shell_NotifyIconW(message, &data) == 0 {
                    self.icon_error.set(GetLastError());
                    return false;
                }
            }
            if message == NIM_ADD {
                data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                Shell_NotifyIconW(NIM_SETVERSION, &data);
                data.uFlags = NIF_TIP | NIF_SHOWTIP;
                Shell_NotifyIconW(NIM_MODIFY, &data);
            }
            true
        }
    }

    fn balloon(&self, hwnd: HWND, title: &str, message: &str) -> bool {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_INFO,
            dwInfoFlags: NIIF_INFO,
            ..Default::default()
        };
        for (slot, value) in data.szInfoTitle.iter_mut().take(63).zip(wide(title)) {
            *slot = value;
        }
        for (slot, value) in data.szInfo.iter_mut().take(255).zip(wide(message)) {
            *slot = value;
        }
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) != 0 }
    }

    fn refresh_icon(&self, hwnd: HWND) {
        if self.stopping.get() {
            return;
        }
        if self.notify(hwnd, NIM_MODIFY) || self.notify(hwnd, NIM_ADD) {
            self.icon_failures.set(0);
            let notice = engine::connection_notice(&self.status());
            if let Some((title, message)) = notice {
                self.startup_notice.set(None);
                if notice != self.last_notice.get() && self.balloon(hwnd, title, message) {
                    self.last_notice.set(notice);
                }
            } else {
                self.last_notice.set(None);
                if let Some((title, message)) = self.startup_notice.get()
                    && self.balloon(hwnd, title, message)
                {
                    self.startup_notice.set(None);
                }
            }
        } else {
            let failures = self.icon_failures.get() + 1;
            self.icon_failures.set(failures);
            if failures >= 5 {
                let code = self.icon_error.get();
                let hint = if code == ERROR_ACCESS_DENIED {
                    "Windows 拒绝访问通知区。请把整个便携目录复制或解压到普通目录（例如桌面），不要从低完整性工作区或沙箱中启动。"
                } else {
                    "请确认 Windows 资源管理器已启动，再重新运行程序。"
                };
                let message = format!("无法注册 FuckNet 通知区图标（Win32 {code}）。{hint}");
                use std::io::Write;
                if Config::load(&self.paths.config)
                    .is_ok_and(|config| config.log_level != LogLevel::Off)
                    && let Ok(mut log) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&self.paths.log)
                {
                    let _ = writeln!(log, "{message}");
                }
                let error = anyhow::anyhow!(message);
                *self.error.borrow_mut() = Some(error);
                self.stop();
            }
        }
    }

    fn menu(&self, hwnd: HWND) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            for (id, label, flags) in [
                (MENU_STATUS, format!("状态：{}", self.status()), MF_GRAYED),
                (RECONNECT, "重新连接".into(), MF_STRING),
                (CONFIG, "打开配置".into(), MF_STRING),
                (LOG, "打开日志".into(), MF_STRING),
                (EXIT, "退出".into(), MF_STRING),
            ] {
                AppendMenuW(menu, flags, id, wide(label).as_ptr());
            }
            let mut mouse = POINT::default();
            GetCursorPos(&mut mouse);
            SetForegroundWindow(hwnd);
            let selected = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                mouse.x,
                mouse.y,
                0,
                hwnd,
                null(),
            ) as usize;
            DestroyMenu(menu);
            PostMessageW(hwnd, WM_NULL, 0, 0);
            match selected {
                RECONNECT if !self.stopping.get() => {
                    let _ = self.actions.send(Action::Reconnect);
                }
                CONFIG => {
                    let _ = Command::new(self.paths.folder.join("FuckNet.exe")).spawn();
                }
                LOG => {
                    if let Err(error) = Command::new(self.paths.folder.join("FuckNet.exe"))
                        .arg("--logs")
                        .spawn()
                    {
                        show_error(&anyhow::Error::from(error).context("无法打开运行日志"));
                    }
                }
                EXIT => self.stop(),
                _ => {}
            }
        }
    }
}

pub fn serve(paths: Paths, options: Options, show_startup_tip: bool) -> Result<()> {
    let class = class_name(&paths.folder);
    let mutex =
        unsafe { CreateMutexW(null(), 0, wide(r"Local\MentoHUST.Portable.Daemon").as_ptr()) };
    if mutex.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let _mutex = Handle(mutex);
    if existing {
        if options.trial || options.foreground || options.capture.is_some() {
            bail!("FuckNet 已在运行；请先从托盘退出");
        }
        if show_startup_tip && !options.apply_existing {
            unsafe {
                MessageBoxW(
                    null_mut(),
                    wide("后台已经在运行，不用再启动。打开 FuckNet 或右键托盘图标即可管理连接。")
                        .as_ptr(),
                    wide("FuckNet 已在运行").as_ptr(),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            return Ok(());
        }
        if is_running(&paths.folder) {
            return if options.apply_existing {
                apply_or_start(&paths.folder, &[])
            } else {
                Ok(())
            };
        }
        bail!("FuckNet 正在启动，或已从另一个目录运行");
    }
    let (actions, receiver) = mpsc::channel();
    let worker_paths = Paths {
        folder: paths.folder.clone(),
        config: paths.config.clone(),
        log: paths.log.clone(),
    };
    let startup_notice = if show_startup_tip && !options.apply_existing {
        Some((
            "FuckNet 已启动",
            "右键点击通知区的 FuckNet 图标可查看状态。",
        ))
    } else {
        None
    };
    let tray = Box::new(Tray {
        paths,
        status: Arc::new(Mutex::new("正在启动".into())),
        actions,
        worker: RefCell::new(None),
        error: RefCell::new(None),
        stopping: Cell::new(false),
        trial: options.trial,
        taskbar_created: unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) },
        icon: if options.trial {
            TrayIcon(null_mut())
        } else {
            TrayIcon::new()
        },
        startup_notice: Cell::new(startup_notice),
        last_notice: Cell::new(None),
        icon_failures: Cell::new(0),
        icon_error: Cell::new(0),
    });
    let status = tray.status.clone();
    unsafe {
        let instance = GetModuleHandleW(null());
        let window_class = WNDCLASSW {
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            lpfnWndProc: Some(window_proc),
            ..Default::default()
        };
        if RegisterClassW(&window_class) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        // A hidden top-level window receives Explorer restart and system shutdown broadcasts.
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            (&*tray as *const Tray).cast(),
        );
        if hwnd.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let trial = options.trial;
        if !trial {
            tray.notify(hwnd, NIM_ADD);
            SetTimer(hwnd, 1, 900, None);
        }
        CTRL_WINDOW.store(hwnd as usize, std::sync::atomic::Ordering::Relaxed);
        if options.foreground {
            SetConsoleCtrlHandler(Some(console_handler), 1);
        }
        let window = hwnd as usize;
        *tray.worker.borrow_mut() = Some(thread::spawn(move || {
            let result = engine::run(&worker_paths, &options, receiver, status);
            PostMessageW(window as HWND, DONE, 0, 0);
            result
        }));
        let result: Result<()> = loop {
            let mut message = MSG::default();
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => break Err(io::Error::last_os_error().into()),
                0 => break Ok(()),
                _ => {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        };
        CTRL_WINDOW.store(0, std::sync::atomic::Ordering::Relaxed);
        SetConsoleCtrlHandler(Some(console_handler), 0);
        tray.stop();
        tray.join();
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        result?;
    }
    if let Some(error) = tray.error.into_inner() {
        return Err(error);
    }
    Ok(())
}

struct Handle(windows_sys::Win32::Foundation::HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct TrayIcon(HICON);

impl TrayIcon {
    fn new() -> Self {
        // Shared icon loaded from the executable's multi-size Windows resource.
        Self(unsafe {
            LoadImageW(
                GetModuleHandleW(null()),
                101usize as *const u16,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
                LR_SHARED,
            )
        })
    }
}
unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_NCCREATE {
            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                (*(l as *const CREATESTRUCTW)).lpCreateParams as isize,
            );
            return DefWindowProcW(hwnd, msg, w, l);
        }
        let Some(tray) = (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Tray).as_ref() else {
            return DefWindowProcW(hwnd, msg, w, l);
        };
        match msg {
            TRAY if matches!(l as u32 & 0xffff, WM_RBUTTONUP | WM_CONTEXTMENU) => tray.menu(hwnd),
            APPLY if !tray.stopping.get() && !tray.trial => {
                if let Ok(config) = Config::load(&tray.paths.config)
                    && tray.actions.send(Action::Apply(Box::new(config))).is_ok()
                {
                    return 1;
                }
            }
            WM_TIMER => tray.refresh_icon(hwnd),
            WM_CLOSE => tray.stop(),
            WM_QUERYENDSESSION => return 1,
            WM_ENDSESSION if w != 0 => {
                tray.stop();
                tray.join();
            }
            DONE => {
                tray.join();
                DestroyWindow(hwnd);
            }
            WM_DESTROY => {
                KillTimer(hwnd, 1);
                tray.notify(hwnd, NIM_DELETE);
                PostQuitMessage(0);
            }
            value if value == tray.taskbar_created && !tray.trial => tray.refresh_icon(hwnd),
            _ => return DefWindowProcW(hwnd, msg, w, l),
        }
        0
    }
}

static CTRL_WINDOW: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
unsafe extern "system" fn console_handler(event: u32) -> i32 {
    if event > 1 {
        return 0;
    }
    let hwnd = CTRL_WINDOW.load(std::sync::atomic::Ordering::Relaxed) as HWND;
    unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) }
}

pub fn attach_console() {
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            windows_sys::Win32::System::Console::AllocConsole();
        }
    }
}
pub fn show_error(err: &anyhow::Error) {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(format!("{err:#}")).as_ptr(),
            wide("FuckNet").as_ptr(),
            MB_ICONERROR,
        );
    }
}
