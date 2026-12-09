use anyhow::{Context, Result, bail};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use crate::{
    config::{Config, Paths},
    engine::{self, Action, Options},
};
use ksni::{blocking::TrayMethods, menu::StandardItem};

const IPC_TIMEOUT: Duration = Duration::from_secs(2);

fn runtime_dir() -> Result<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    let parent = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let dir = parent.join(format!("fucknet-{uid}"));
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        bail!("FuckNet 运行目录不是当前用户的私有目录");
    }
    Ok(dir)
}

fn endpoint() -> Result<PathBuf> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hash = DefaultHasher::new();
    Paths::local()?.config.hash(&mut hash);
    Ok(runtime_dir()?.join(format!("{:016x}.sock", hash.finish())))
}

fn request(command: u8) -> Result<bool> {
    let mut socket = match UnixStream::connect(endpoint()?) {
        Ok(socket) => socket,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error.into()),
    };
    socket.set_read_timeout(Some(IPC_TIMEOUT))?;
    socket.set_write_timeout(Some(IPC_TIMEOUT))?;
    socket.write_all(&[command])?;
    let mut reply = [0];
    socket.read_exact(&mut reply).context("守护程序没有应答")?;
    if reply != [1] {
        bail!("守护程序未接受请求");
    }
    Ok(true)
}

pub fn is_running(_folder: &Path) -> bool {
    endpoint().is_ok_and(|path| UnixStream::connect(path).is_ok())
}

pub fn stop(_folder: &Path) -> Result<()> {
    if !request(b'Q')? {
        bail!("守护程序未运行");
    }
    Ok(())
}

pub fn apply_or_start(folder: &Path, args: &[&OsStr]) -> Result<()> {
    if args.is_empty() {
        if request(b'A')? {
            return Ok(());
        }
    } else if is_running(folder) {
        bail!("请先断开当前连接，再开始试运行");
    }
    let mut command = Command::new(folder.join("core"));
    if args.is_empty() {
        command.arg("--apply");
    } else {
        command.args(args);
    }
    let mut child = command
        .stdin(Stdio::null())
        .spawn()
        .context("无法启动 core")?;
    if args.is_empty() {
        let deadline = Instant::now() + IPC_TIMEOUT;
        while Instant::now() < deadline {
            if request(b'?')? {
                thread::spawn(move || {
                    let _ = child.wait();
                });
                return Ok(());
            }
            if let Some(status) = child.try_wait()? {
                bail!("守护程序未启动：{status}");
            }
            thread::sleep(Duration::from_millis(25));
        }
        bail!("未收到守护程序启动应答");
    }
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn notify(title: &'static str, body: &str) {
    let message = body.to_owned();
    thread::spawn(move || {
        let _ = Command::new("/usr/bin/notify-send")
            .args(["--app-name=FuckNet", title, &message])
            .status();
    });
}

fn lock() -> Result<Option<File>> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(runtime_dir()?.join("daemon.lock"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(file));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock {
        return Ok(None);
    }
    Err(error.into())
}

struct SocketGuard(PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn serve(paths: Paths, options: Options, show_startup_tip: bool) -> Result<()> {
    let Some(_lock) = lock()? else {
        if options.apply_existing && request(b'A')? {
            return Ok(());
        }
        if show_startup_tip
            && !options.apply_existing
            && !options.trial
            && options.capture.is_none()
        {
            let _ = Command::new("/usr/bin/notify-send")
                .args([
                    "--app-name=FuckNet",
                    "FuckNet 已在运行",
                    "后台不用再启动，打开 FuckNet 就能管理连接。",
                ])
                .status();
            return Ok(());
        }
        bail!("FuckNet 已在运行；请先断开现有连接");
    };
    let socket_path = endpoint()?;
    match fs::remove_file(&socket_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&socket_path)?;
    let _socket = SocketGuard(socket_path);
    listener.set_nonblocking(true)?;
    let stop_requested = Arc::new(AtomicBool::new(false));
    let signal = stop_requested.clone();
    ctrlc::set_handler(move || {
        signal.store(true, Ordering::Relaxed);
    })?;
    let (send, receiver) = mpsc::channel();
    let status = Arc::new(Mutex::new(String::new()));
    let config_path = paths.config.clone();
    let trial = options.trial;
    if !trial && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        let tray = LinuxTray {
            folder: paths.folder.clone(),
            status: status.clone(),
            commands: send.clone(),
            stop: stop_requested.clone(),
        };
        thread::spawn(move || {
            let stop = tray.stop.clone();
            if let Ok(_handle) = tray.assume_sni_available(true).spawn() {
                while !stop.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(300));
                }
            }
        });
    }
    if show_startup_tip && !trial && !options.apply_existing {
        notify("FuckNet 已启动", "可以在托盘或诊断工具里查看连接状态。");
    }
    let worker_status = status.clone();
    let worker = thread::spawn(move || engine::run(&paths, &options, receiver, worker_status));
    let service = (|| -> Result<()> {
        let mut last_notice = None;
        while !worker.is_finished() && !stop_requested.load(Ordering::Relaxed) {
            if !trial {
                let notice = status
                    .lock()
                    .ok()
                    .and_then(|status| engine::connection_notice(&status));
                if notice != last_notice {
                    last_notice = notice;
                    if let Some((title, message)) = notice {
                        notify(title, message);
                    }
                }
            }
            let (mut client, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(35));
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if client
                .set_read_timeout(Some(Duration::from_millis(350)))
                .is_err()
            {
                continue;
            }
            let mut command = [0];
            if client.read_exact(&mut command).is_err() {
                continue;
            }
            let accepted = match command[0] {
                b'?' => true,
                b'Q' => {
                    stop_requested.store(true, Ordering::Relaxed);
                    true
                }
                b'A' if !trial => Config::load(&config_path)
                    .is_ok_and(|config| send.send(Action::Apply(Box::new(config))).is_ok()),
                _ => false,
            };
            let _ = client.write_all(&[u8::from(accepted)]);
        }
        Ok(())
    })();
    stop_requested.store(true, Ordering::Relaxed);
    let _ = send.send(Action::Stop);
    let result = worker
        .join()
        .map_err(|_| anyhow::anyhow!("认证线程异常退出"))?;
    service.and(result)
}

struct LinuxTray {
    folder: PathBuf,
    status: engine::Status,
    commands: mpsc::Sender<Action>,
    stop: Arc<AtomicBool>,
}

impl ksni::Tray for LinuxTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "fucknet".into()
    }
    fn title(&self) -> String {
        "FuckNet".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let rgba = include_bytes!(concat!(env!("OUT_DIR"), "/fucknet.rgba"));
        let data = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[3], p[0], p[1], p[2]])
            .collect();
        vec![ksni::Icon {
            width: 64,
            height: 64,
            data,
        }]
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        let status = self
            .status
            .lock()
            .map(|status| status.clone())
            .unwrap_or_default();
        vec![
            StandardItem {
                label: format!("状态：{status}"),
                enabled: false,
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "重新连接".into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.commands.send(Action::Reconnect);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "打开配置".into(),
                activate: Box::new(|tray: &mut Self| {
                    tray.open_config(&[]);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "运行日志".into(),
                activate: Box::new(|tray: &mut Self| {
                    tray.open_config(&["--logs"]);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "退出".into(),
                activate: Box::new(|tray: &mut Self| {
                    tray.stop.store(true, Ordering::Relaxed);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

impl LinuxTray {
    fn open_config(&self, args: &[&str]) {
        let exe = self.folder.join("fucknet");
        let args: Vec<_> = args.iter().map(|s| (*s).to_owned()).collect();
        thread::spawn(move || {
            let _ = Command::new(exe).args(args).status();
        });
    }
}

pub fn attach_console() {}
pub fn show_error(error: &anyhow::Error) {
    eprintln!("{error:#}");
    let _ = Command::new("/usr/bin/notify-send")
        .args(["--app-name=FuckNet", "FuckNet", &format!("{error:#}")])
        .status();
}

pub fn probe(folder: &Path, interface: &str) -> Result<String> {
    if interface.is_empty() {
        bail!("请先选择网卡");
    }
    let result = Command::new(folder.join("core"))
        .args(["--probe-interface", interface])
        .output()?;
    if !result.status.success() {
        bail!("{}", String::from_utf8_lossy(&result.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
}
