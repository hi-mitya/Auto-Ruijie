use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

const CONFIG_NAME: &str = "fucknet.json";
const LOG_NAME: &str = "core.log";

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Off,
    #[default]
    Basic,
    Detailed,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub accounts: Vec<Account>,
    pub active: Option<usize>,
    pub interface_id: String,
    pub enable: bool,
    pub auto_connect: bool,
    pub log_level: LogLevel,
    pub ipaddr: String,
    pub gateway: String,
    pub mask: String,
    pub dns: String,
    pub ping: String,
    pub timeout: u64,
    pub interval: u64,
    pub wait: u64,
    pub fail_number: u32,
    pub multicast_address: u8,
    pub dhcp_mode: u8,
    pub dhcp_script: String,
    pub version: String,
    pub client_exe: String,
    pub wifi_guard: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            accounts: vec![],
            active: None,
            interface_id: String::new(),
            enable: true,
            auto_connect: false,
            log_level: LogLevel::default(),
            wifi_guard: true,
            ipaddr: "0.0.0.0".into(),
            gateway: "0.0.0.0".into(),
            mask: "255.255.255.0".into(),
            dns: "0.0.0.0".into(),
            ping: "0.0.0.0".into(),
            timeout: 8,
            interval: 30,
            wait: 15,
            fail_number: 0,
            multicast_address: 1,
            dhcp_mode: 2,
            dhcp_script: "ipconfig /renew".into(),
            version: "5.00".into(),
            client_exe: String::new(),
        }
    }
}

impl Config {
    pub(crate) fn same_connection(&self, other: &Self) -> bool {
        fn connection_only(config: &Config) -> Config {
            let mut connection = config.clone();
            connection.accounts = config.account().ok().cloned().into_iter().collect();
            connection.active = (!connection.accounts.is_empty()).then_some(0);
            connection.auto_connect = false;
            connection.log_level = LogLevel::default();
            connection
        }
        connection_only(self) == connection_only(other)
    }

    pub fn account(&self) -> Result<&Account> {
        self.active
            .and_then(|i| self.accounts.get(i))
            .context("请先选择要连接的账号")
    }

    pub fn remove_account(&mut self, index: usize) {
        self.accounts.remove(index);
        self.active = self.active.and_then(|active| match active.cmp(&index) {
            std::cmp::Ordering::Less => Some(active),
            std::cmp::Ordering::Equal => None,
            std::cmp::Ordering::Greater => Some(active - 1),
        });
    }

    pub fn validate(&self, connect: bool) -> Result<()> {
        if [self.timeout, self.interval, self.wait]
            .iter()
            .any(|v| !(1..=86400).contains(v))
        {
            bail!("超时、间隔、重连等待必须为 1–86400 秒");
        }
        if self.dhcp_mode > 3 || self.multicast_address > 2 {
            bail!("DHCP 或认证模式无效");
        }
        for value in [&self.ipaddr, &self.gateway, &self.mask, &self.dns] {
            if !value.is_empty() {
                value
                    .parse::<Ipv4Addr>()
                    .with_context(|| format!("IPv4 地址无效：{value}"))?;
            }
        }
        if !matches!(self.version.trim(), "" | "auto") {
            crate::protocol::version(self.version.trim())?;
        }
        if connect && self.enable {
            let account = self.account()?;
            if account.username.trim().is_empty()
                || account.username.len() > 255
                || account.password.is_empty()
            {
                bail!("请检查一下用户名和密码：两项都要填，用户名最多 255 字节。");
            }
            if self.interface_id.is_empty() {
                bail!("请在本机选择网卡");
            }
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("配置文件格式无效"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err.into()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(path.parent().context("缺少配置目录")?)?;
        serde_json::to_writer_pretty(&mut file, self)?;
        file.write_all(b"\n")?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    }
}

pub struct Paths {
    pub folder: PathBuf,
    pub config: PathBuf,
    pub log: PathBuf,
}

impl Paths {
    pub fn local() -> Result<Self> {
        let exe = std::env::current_exe()?;
        let folder = exe.parent().context("无法定位程序目录")?.to_owned();
        #[cfg(windows)]
        let data = folder.clone();
        #[cfg(target_os = "linux")]
        let data = if let Some(path) = std::env::var_os("FUCKNET_HOME") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                bail!("FUCKNET_HOME 必须是绝对路径");
            }
            path
        } else if folder.join(CONFIG_NAME).is_file() {
            folder.clone()
        } else {
            crate::platform::config_home()?.join("fucknet")
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&data)?;
        }
        Ok(Self {
            config: data.join(CONFIG_NAME),
            log: data.join(LOG_NAME),
            folder,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_book_changes_do_not_require_reauthentication() -> Result<()> {
        let mut running = Config::default();
        running.accounts.push(Account {
            username: "student".into(),
            password: "original".into(),
        });
        running.active = Some(0);
        let mut edited = running.clone();
        edited.accounts.insert(0, Account::default());
        edited.active = Some(1);
        edited.auto_connect = true;
        edited.log_level = LogLevel::Off;
        assert!(running.same_connection(&edited));
        edited.accounts[1].password = "corrected".into();
        assert!(!running.same_connection(&edited));
        Ok(())
    }

    #[test]
    fn saves_and_loads_portable_accounts() -> Result<()> {
        let directory = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
        let current = directory.path().join(CONFIG_NAME);
        let mut cfg = Config::default();
        cfg.accounts.push(Account {
            username: "student".into(),
            password: "a b".into(),
        });
        cfg.active = Some(0);
        cfg.save(&current)?;
        cfg.accounts.push(Account {
            username: "other".into(),
            password: "new pass".into(),
        });
        cfg.active = Some(1);
        cfg.save(&current)?;
        assert_eq!(Config::load(&current)?.account()?.password, "new pass");
        assert!(!cfg.auto_connect);
        Ok(())
    }
}
