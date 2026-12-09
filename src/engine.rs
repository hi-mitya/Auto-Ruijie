use crate::{
    config::{Config, Paths},
    pcap::Pcap,
    platform::{self, Adapter},
    protocol::{self, Frames},
};
use anyhow::{Context, Result, bail};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::{Ipv4Addr, ToSocketAddrs},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub type Status = Arc<Mutex<String>>;

const ONLINE: &str = "已连接";
const ONLINE_WAITING: &str = "已连接，等待服务端心跳";
const REJECTED: &str = "校园网没通过认证。检查一下账号和密码，再点「保存并连接」。";
const CONNECTION_ERROR: &str = "连接错误：";

pub(crate) fn connection_notice(status: &str) -> Option<(&'static str, &'static str)> {
    match status {
        ONLINE | ONLINE_WAITING => Some(("校园网连上了", "现在可以上网了。")),
        REJECTED => Some(("这次没连上", REJECTED)),
        status if status.starts_with(CONNECTION_ERROR) => {
            Some(("校园网没连上", "到「运行日志」看看具体原因，再试一次。"))
        }
        _ => None,
    }
}

pub enum Action {
    Apply(Box<Config>),
    Reconnect,
    Stop,
}

#[derive(Default)]
pub struct Options {
    pub verbose: bool,
    pub foreground: bool,
    pub capture: Option<PathBuf>,
    pub trial: bool,
    pub apply_existing: bool,
}

struct Output {
    log: File,
    capture: Option<File>,
    status: Status,
    verbose: bool,
    foreground: bool,
}

impl Output {
    fn open(paths: &Paths, options: &Options, status: Status) -> Result<Self> {
        if fs::metadata(&paths.log).is_ok_and(|m| m.len() > 2 * 1024 * 1024) {
            let _ = fs::rename(&paths.log, paths.log.with_extension("previous.log"));
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log)?;
        let capture = options
            .capture
            .as_ref()
            .map(|p| -> Result<File> {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(p)
                    .context("无法创建抓包文件（不会覆盖已存在的文件）")?;
                file.write_all(&[
                    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0,
                    1, 0, 0, 0,
                ])?;
                Ok(file)
            })
            .transpose()?;
        Ok(Self {
            log,
            capture,
            status,
            verbose: options.verbose,
            foreground: options.foreground,
        })
    }

    fn log(&mut self, message: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let _ = writeln!(self.log, "[{}] {message}", now.as_secs());
        if self.foreground {
            eprintln!("{message}");
        }
    }

    fn state(&mut self, message: &str) {
        if let Ok(mut status) = self.status.lock() {
            *status = message.to_owned();
        }
        self.log(message);
    }

    fn packet(&mut self, send: bool, packet: &[u8]) -> Result<()> {
        if self.verbose {
            let bytes = packet
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            self.log(&format!(
                "{} {} 字节：{bytes}",
                if send { "TX" } else { "RX" },
                packet.len()
            ));
        }
        if let Some(file) = &mut self.capture {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            for value in [
                now.as_secs() as u32,
                now.subsec_micros(),
                packet.len() as u32,
                packet.len() as u32,
            ] {
                file.write_all(&value.to_le_bytes())?;
            }
            file.write_all(packet)?;
        }
        Ok(())
    }
}

pub fn run(
    paths: &Paths,
    options: &Options,
    actions: Receiver<Action>,
    status: Status,
) -> Result<()> {
    let mut output = Output::open(paths, options, status)?;
    let mut config = Config::load(&paths.config);
    loop {
        while let Ok(action) = actions.try_recv() {
            match action {
                Action::Stop => return Ok(()),
                Action::Apply(updated) => config = Ok(*updated),
                Action::Reconnect => {}
            }
        }
        let result = match &config {
            Ok(cfg) if !cfg.enable => {
                output.state("认证已禁用");
                Ok(None)
            }
            Ok(cfg) => match Session::open(cfg, &paths.folder) {
                Ok(mut session) => {
                    let result = session.run(&actions, &mut output, options.trial);
                    session.logoff(&mut output);
                    result.map(Some)
                }
                Err(error) => Err(error),
            },
            Err(error) => Err(anyhow::anyhow!("{error:#}")),
        };
        let action = match result {
            Ok(Some(Action::Stop)) => return Ok(()),
            Ok(Some(action)) => action,
            other => {
                if let Err(error) = other {
                    output.state(&format!("{CONNECTION_ERROR}{error:#}"));
                    if options.trial {
                        return Err(error);
                    }
                }
                if options.trial {
                    bail!("认证已禁用");
                }
                match actions.recv() {
                    Ok(action) => action,
                    Err(_) => return Ok(()),
                }
            }
        };
        match action {
            Action::Apply(updated) => config = Ok(*updated),
            Action::Reconnect => {}
            Action::Stop => return Ok(()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Identity,
    Challenge,
    Echo,
    WaitEcho,
    Retry,
    Dhcp,
    Wifi,
    Stopped,
}

struct Session<'a> {
    cfg: &'a Config,
    pcap: Pcap,
    frames: Frames,
    code: Vec<u8>,
    version: (u8, u8),
    dhcp: u8,
    state: State,
    deadline: Instant,
    request: Vec<u8>,
    sends: u8,
    failures: u32,
    locked: bool,
    outstanding: bool,
    key: u32,
    sequence: u32,
    dhcp_child: Option<Child>,
    #[cfg(target_os = "linux")]
    dhcp_started: Option<Instant>,
    on_wifi: bool,
}

impl<'a> Session<'a> {
    fn open(cfg: &'a Config, folder: &Path) -> Result<Self> {
        cfg.validate(true)?;
        let path = platform::client_path(folder, &cfg.client_exe);
        let version = match cfg.version.trim() {
            "auto" | "" => path
                .as_deref()
                .map(platform::file_version)
                .transpose()?
                .unwrap_or((5, 0)),
            version => protocol::version(version)?,
        };
        let code = if version == (0, 0) {
            vec![]
        } else {
            path.as_deref()
                .map(protocol::client_code)
                .transpose()?
                .unwrap_or_default()
        };
        let adapters = platform::adapters()?;
        let adapter = select(cfg, &adapters)?;
        let pcap = open_adapter(adapter)?;
        let frames = Frames {
            local: adapter.mac,
            dest: multicast(cfg.multicast_address),
            mode: cfg.multicast_address,
            fill: build_fill(cfg, version, cfg.dhcp_mode, adapter)?,
        };
        Ok(Self {
            cfg,
            pcap,
            frames,
            code,
            version,
            dhcp: cfg.dhcp_mode,
            state: State::Start,
            deadline: Instant::now(),
            request: vec![],
            sends: 0,
            failures: 0,
            locked: false,
            outstanding: false,
            key: 0,
            sequence: 0x102b,
            dhcp_child: None,
            #[cfg(target_os = "linux")]
            dhcp_started: None,
            on_wifi: adapter.wifi,
        })
    }

    fn run(
        &mut self,
        actions: &Receiver<Action>,
        output: &mut Output,
        trial: bool,
    ) -> Result<Action> {
        let mut wifi_check = Instant::now();
        let trial_end = Instant::now() + Duration::from_secs(90);
        self.state = if self.dhcp == 3 {
            State::Dhcp
        } else {
            State::Start
        };
        loop {
            if self.state == State::Stopped {
                if trial {
                    bail!("{REJECTED}");
                }
                return Ok(actions.recv().unwrap_or(Action::Stop));
            }
            match actions.recv_timeout(Duration::from_millis(40)) {
                Ok(Action::Apply(updated))
                    if matches!(self.state, State::Echo | State::WaitEcho)
                        && self.cfg.same_connection(&updated) =>
                {
                    // Only the saved account list or startup preferences changed.
                }
                Ok(action) => return Ok(action),
                Err(RecvTimeoutError::Disconnected) => return Ok(Action::Stop),
                Err(RecvTimeoutError::Timeout) => {}
            }
            if trial && Instant::now() >= trial_end {
                bail!("试运行未能在 90 秒内完成认证");
            }
            if !self.on_wifi && self.cfg.wifi_guard && Instant::now() >= wifi_check {
                wifi_check = Instant::now() + Duration::from_secs(2);
                let connected = platform::adapters()?
                    .iter()
                    .any(|adapter| adapter.wifi && adapter.up);
                if connected && self.state != State::Wifi {
                    self.logoff(output);
                    self.cancel_dhcp();
                    self.state = State::Wifi;
                    output.state("Wi-Fi 已连接，暂停有线认证");
                } else if !connected && self.state == State::Wifi {
                    self.dhcp = self.cfg.dhcp_mode;
                    let adapters = platform::adapters()?;
                    self.frames.fill = build_fill(
                        self.cfg,
                        self.version,
                        self.dhcp,
                        select(self.cfg, &adapters)?,
                    )?;
                    self.reset();
                    self.enter(if self.dhcp == 3 {
                        State::Dhcp
                    } else {
                        State::Start
                    });
                }
            }
            if matches!(self.state, State::Wifi | State::Stopped) {
                continue;
            }
            for _ in 0..32 {
                let Some(bytes) = self.pcap.receive()? else {
                    break;
                };
                if bytes.get(6..12) == Some(&self.frames.local) {
                    continue;
                }
                let packet = bytes.to_vec();
                output.packet(false, &packet)?;
                self.packet(&packet, output)?;
                if self.state == State::Stopped {
                    break;
                }
            }
            if trial && matches!(self.state, State::Echo | State::WaitEcho) {
                output.log("试运行成功，正在退出认证");
                return Ok(Action::Stop);
            }
            if Instant::now() >= self.deadline {
                self.tick(output)?;
            }
        }
    }

    fn enter(&mut self, state: State) {
        self.state = state;
        self.sends = 0;
        self.deadline = Instant::now();
    }

    fn reset(&mut self) {
        self.locked = false;
        self.frames.mode = self.cfg.multicast_address;
        self.frames.dest = multicast(self.frames.mode);
    }

    fn retry(&mut self, output: &mut Output) {
        self.logoff(output);
        self.reset();
        self.enter(State::Retry);
        self.deadline += Duration::from_secs(self.cfg.wait);
        output.state("等待重连");
    }

    fn send(&self, packet: &[u8], output: &mut Output) -> Result<()> {
        self.pcap.send(packet)?;
        output.packet(true, packet)
    }

    fn logoff(&mut self, output: &mut Output) {
        if self.outstanding {
            match self.send(&self.frames.control(2), output) {
                Ok(()) => output.log("已发送 Logoff"),
                Err(error) => output.log(&format!("发送 Logoff 失败：{error:#}")),
            }
            self.outstanding = false;
        }
    }

    fn cancel_dhcp(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.dhcp_started = None;
        }
        if let Some(mut child) = self.dhcp_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn tick(&mut self, output: &mut Output) -> Result<()> {
        match self.state {
            State::Wifi | State::Stopped => return Ok(()),
            State::Retry => self.enter(State::Start),
            State::Dhcp => return self.renew(output),
            State::WaitEcho => {
                self.sends += 1;
                if self.sends < 4 {
                    self.deadline = Instant::now() + Duration::from_secs(self.cfg.interval);
                    return Ok(());
                }
                self.enter(State::Echo);
            }
            State::Start | State::Identity | State::Challenge if self.sends >= 3 => {
                self.retry(output);
                return Ok(());
            }
            _ => {}
        }
        let account = self.cfg.account()?;
        let (packet, status, delay) = match self.state {
            State::Start => (self.frames.control(1), "寻找服务器", self.cfg.timeout),
            State::Identity => (
                self.frames
                    .identity(&self.request, account.username.as_bytes()),
                "发送用户名",
                self.cfg.timeout,
            ),
            State::Challenge => (
                self.frames.challenge(
                    &self.request,
                    account.username.as_bytes(),
                    account.password.as_bytes(),
                    &self.code,
                )?,
                "正在认证",
                self.cfg.timeout,
            ),
            State::Echo => {
                let packet = self.frames.echo(self.key, self.sequence);
                self.sequence = self.sequence.wrapping_add(1);
                (packet, ONLINE, self.cfg.interval)
            }
            _ => return Ok(()),
        };
        self.outstanding = true;
        self.send(&packet, output)?;
        if self.sends == 0 {
            output.state(status);
        }
        self.sends = self.sends.saturating_add(1);
        self.deadline = Instant::now() + Duration::from_secs(delay);
        Ok(())
    }

    fn packet(&mut self, packet: &[u8], output: &mut Output) -> Result<()> {
        if packet.len() < 18
            || packet[12..14] != [0x88, 0x8e]
            || packet[6..12] == self.frames.local
            || (packet[..6] != self.frames.local && packet[0] & 1 == 0)
            || (self.locked && packet[6..12] != self.frames.dest)
            || matches!(self.state, State::Dhcp | State::Retry)
        {
            return Ok(());
        }
        if packet[15] == 5 && self.locked && matches!(self.state, State::Echo | State::WaitEcho) {
            self.enter(State::Echo);
            return Ok(());
        }
        if packet[15] != 0 || packet.len() < 22 {
            return Ok(());
        }
        match (packet[18], packet.get(22).copied()) {
            (1, Some(1))
                if matches!(
                    self.state,
                    State::Start
                        | State::Identity
                        | State::Challenge
                        | State::Echo
                        | State::WaitEcho
                ) =>
            {
                if !self.locked {
                    self.frames.dest.copy_from_slice(&packet[6..12]);
                    self.locked = true;
                }
                if packet.get(23..32) == Some(b"User name") {
                    self.frames.mode = 2;
                }
                self.request = packet.to_vec();
                self.enter(State::Identity);
            }
            (1, Some(4))
                if self.locked
                    && matches!(self.state, State::Identity | State::Challenge)
                    && packet
                        .get(23)
                        .is_some_and(|size| *size == 16 && packet.len() >= 40) =>
            {
                self.request = packet.to_vec();
                self.enter(State::Challenge);
            }
            (3, _) if self.locked && matches!(self.state, State::Identity | State::Challenge) => {
                self.failures = 0;
                if self.frames.mode != 2 {
                    self.key = protocol::echo_key(packet);
                }
                for message in protocol::server_messages(packet) {
                    output.log(&format!("服务端：{message}"));
                }
                self.enter(if matches!(self.dhcp, 1 | 2) {
                    State::Dhcp
                } else if self.frames.mode == 2 {
                    State::WaitEcho
                } else {
                    State::Echo
                });
                if self.state == State::WaitEcho {
                    output.state(ONLINE_WAITING);
                }
            }
            (4, _) if self.locked => {
                for message in protocol::server_messages(packet) {
                    output.log(&format!("服务端：{message}"));
                }
                if matches!(self.state, State::Echo | State::WaitEcho) {
                    self.retry(output);
                } else {
                    self.failures = self.failures.saturating_add(1);
                    output.log(&format!("认证失败，第 {} 次", self.failures));
                    if self.state == State::Challenge
                        || (self.cfg.fail_number != 0 && self.failures >= self.cfg.fail_number)
                    {
                        self.logoff(output);
                        self.enter(State::Stopped);
                        output.state(REJECTED);
                    } else {
                        self.retry(output);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn renew(&mut self, output: &mut Output) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self
            .dhcp_started
            .is_some_and(|started| started.elapsed() >= Duration::from_secs(25))
        {
            self.cancel_dhcp();
            bail!(
                "等待网卡取得 IPv4 超时；请确认 NetworkManager 启用了自动 DHCP，或检查自定义 DHCP 命令"
            );
        }
        if let Some(child) = &mut self.dhcp_child {
            let Some(status) = child.try_wait()? else {
                return Ok(());
            };
            if !status.success() {
                output.log(&format!("DHCP 命令退出：{status}"));
                #[cfg(target_os = "linux")]
                bail!("DHCP 命令执行失败：{status}；请检查网卡的 NetworkManager 配置");
            }
            self.dhcp_child = None;
            self.sends = 1;
            self.deadline = Instant::now() + Duration::from_secs(1);
            return Ok(());
        }
        if self.sends == 0 {
            output.state("正在更新 IP");
            #[cfg(target_os = "linux")]
            {
                self.dhcp_started = Some(Instant::now());
            }
            let command = self.cfg.dhcp_script.trim();
            let adapters = platform::adapters()?;
            let adapter = select(self.cfg, &adapters)?;
            self.dhcp_child = Some(
                platform::dhcp_command(&adapter.name, command)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            return Ok(());
        }
        let adapters = platform::adapters()?;
        let adapter = select(self.cfg, &adapters)?;
        #[cfg(target_os = "linux")]
        {
            if matches!(self.cfg.ipaddr.as_str(), "" | "0.0.0.0") && adapter.addresses[0] == [0; 4]
            {
                self.deadline = Instant::now() + Duration::from_millis(500);
                return Ok(());
            }
            self.dhcp_started = None;
        }
        self.dhcp += 3;
        self.frames.fill = build_fill(self.cfg, self.version, self.dhcp, adapter)?;
        self.enter(if self.dhcp == 5 {
            State::Echo
        } else {
            State::Start
        });
        Ok(())
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.cancel_dhcp();
    }
}

fn multicast(mode: u8) -> protocol::Mac {
    if mode == 1 {
        protocol::RUIJIE
    } else {
        protocol::STANDARD
    }
}

fn select<'a>(cfg: &Config, adapters: &'a [Adapter]) -> Result<&'a Adapter> {
    adapters
        .iter()
        .find(|a| a.supports_authentication() && a.id.eq_ignore_ascii_case(&cfg.interface_id))
        .context("本机没有配置中的实体网卡；请重新选择有线网卡或 Wi-Fi")
}

fn open_adapter(adapter: &Adapter) -> Result<Pcap> {
    Pcap::open(&adapter.id).with_context(|| {
        if adapter.wifi {
            format!("无法打开 Wi-Fi 网卡「{}」；请先在系统中连接校园网 SSID，并保持网卡处于普通连接模式", adapter.name)
        } else {
            format!("无法打开有线网卡「{}」", adapter.name)
        }
    })
}

fn build_fill(cfg: &Config, version: (u8, u8), dhcp: u8, adapter: &Adapter) -> Result<Vec<u8>> {
    let mut addresses = adapter.addresses;
    for (target, value) in
        addresses
            .iter_mut()
            .zip([&cfg.ipaddr, &cfg.mask, &cfg.gateway, &cfg.dns])
    {
        if !matches!(value.as_str(), "" | "0.0.0.0") {
            *target = value.parse::<Ipv4Addr>()?.octets();
        }
    }
    protocol::fill(version, dhcp, addresses, adapter.mac)
}

pub fn probe(cfg: &Config, folder: &Path) -> Result<String> {
    let adapters = platform::adapters()?;
    let adapter = select(cfg, &adapters)?;
    let _capture = open_adapter(adapter)?;
    if !matches!(cfg.ping.trim(), "" | "0.0.0.0") {
        (cfg.ping.trim(), 0)
            .to_socket_addrs()?
            .find(|address| address.is_ipv4())
            .context("检测地址没有 IPv4 解析结果")?;
    }
    if let Some(path) = platform::client_path(folder, &cfg.client_exe) {
        protocol::client_code(&path)?;
    }
    Ok(format!(
        "{}：pcap 已成功打开网卡；未发送认证帧",
        adapter.name
    ))
}
