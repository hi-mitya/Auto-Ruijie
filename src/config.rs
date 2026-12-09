use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub accounts: Vec<Account>,
    pub active: Option<usize>,
    pub interface_id: String,
    pub enable: bool,
    pub auto_connect: bool,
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
    pub fn account(&self) -> Result<&Account> {
        self.active
            .and_then(|i| self.accounts.get(i))
            .context("请先选择要连接的账号")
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
                bail!("请填写用户名及密码；用户名最多 255 字节");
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

    pub fn import(path: &Path) -> Result<(Self, String)> {
        let content = fs::read_to_string(path)?;
        let mut value: serde_json::Value = if content
            .trim_start_matches('\u{feff}')
            .trim_start()
            .starts_with('{')
        {
            serde_json::from_str(content.trim_start_matches('\u{feff}'))?
        } else {
            let mut options = serde_json::Map::new();
            for line in content.lines() {
                let Some(("option", rest)) = line.trim().split_once(char::is_whitespace) else {
                    continue;
                };
                let Some((key, raw)) = rest.trim_start().split_once(char::is_whitespace) else {
                    continue;
                };
                let raw = raw.trim();
                let value = raw.trim_matches('\'');
                let parsed = match key {
                    "enable" | "auto_connect" => serde_json::Value::Bool(value == "1"),
                    "timeout" | "interval" | "wait" | "fail_number" | "multicast_address"
                    | "dhcp_mode" => serde_json::Value::from(
                        value
                            .parse::<u64>()
                            .with_context(|| format!("无效选项：{key}"))?,
                    ),
                    _ => serde_json::Value::from(value),
                };
                options.insert(key.into(), parsed);
            }
            if options.is_empty() {
                bail!("未找到 OpenWrt 配置选项");
            }
            options.into()
        };
        let fields = value.as_object_mut().context("配置应为 JSON 对象")?;
        let hint = fields
            .get("interface_description")
            .or_else(|| fields.get("interface"))
            .and_then(|text| text.as_str())
            .unwrap_or_default()
            .to_owned();
        if !fields.contains_key("accounts") {
            let username = fields
                .remove("username")
                .and_then(|x| x.as_str().map(str::to_owned))
                .unwrap_or_default();
            let password = fields
                .remove("password")
                .and_then(|x| x.as_str().map(str::to_owned))
                .unwrap_or_default();
            if !username.is_empty() || !password.is_empty() {
                fields.insert(
                    "accounts".into(),
                    serde_json::to_value(vec![Account { username, password }])?,
                );
                fields.insert("active".into(), 0.into());
            }
        }
        fields.insert("auto_connect".into(), false.into());
        let mut result: Self = serde_json::from_value(value)?;
        if let Some(start) = result.interface_id.find('{') {
            result.interface_id = result.interface_id[start..].to_owned();
        }
        Ok((result, hint))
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
        } else if folder.join("mhconfig.json").is_file() {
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
            config: data.join("mhconfig.json"),
            log: data.join("mhcore.log"),
            folder,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_and_saves_portable_accounts() -> Result<()> {
        let directory = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
        let old = directory.path().join("old");
        let current = directory.path().join("mhconfig.json");
        fs::write(
            &old,
            "config mentohust\n  option    username   'student'\n  option password 'a b'\n  option timeout '9'\n  option interface 'eth0'\n",
        )?;
        let (mut cfg, hint) = Config::import(&old)?;
        assert_eq!(hint, "eth0");
        assert_eq!(cfg.timeout, 9);
        assert_eq!(cfg.account()?.password, "a b");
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
