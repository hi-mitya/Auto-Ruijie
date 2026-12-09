use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    ffi::OsStr,
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone)]
pub struct Adapter {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mac: [u8; 6],
    pub addresses: [[u8; 4]; 4],
    pub wifi: bool,
    pub wired: bool,
    pub up: bool,
}

impl Adapter {
    pub fn supports_authentication(&self) -> bool {
        self.wired || self.wifi
    }
}

fn ip_json(args: &[&str]) -> Result<Vec<Value>> {
    let output = Command::new("/usr/sbin/ip")
        .args(args)
        .output()
        .context("无法运行 ip；请安装 iproute2")?;
    if !output.status.success() {
        bail!(
            "ip 命令失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn ipv4(value: Option<&str>) -> [u8; 4] {
    value
        .and_then(|v| v.parse::<Ipv4Addr>().ok())
        .map(|v| v.octets())
        .unwrap_or_default()
}

pub fn adapters() -> Result<Vec<Adapter>> {
    let links = ip_json(&["-j", "-4", "address", "show"])?;
    let routes = ip_json(&["-j", "-4", "route", "show", "default"])?;
    let resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dns = resolv
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .map(|entry| ipv4(entry.split_whitespace().next()))
        .find(|addr| *addr != [0; 4])
        .unwrap_or_default();
    let mut result = Vec::new();
    for link in &links {
        let Some(name) = link["ifname"].as_str() else {
            continue;
        };
        if link["link_type"] != "ether" {
            continue;
        }
        let Some(mac) = link["address"].as_str().and_then(|addr| {
            addr.split(':')
                .map(|b| u8::from_str_radix(b, 16))
                .collect::<Result<Vec<_>, _>>()
                .ok()?
                .try_into()
                .ok()
        }) else {
            continue;
        };
        let sysfs = Path::new("/sys/class/net").join(name);
        let wifi = sysfs.join("phy80211").exists() || sysfs.join("wireless").exists();
        let wired = !wifi && sysfs.join("device").exists();
        let up = link["operstate"] == "UP";
        let address = link["addr_info"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|addr| addr["family"] == "inet" && addr["scope"] == "global");
        let local = ipv4(address.and_then(|addr| addr["local"].as_str()));
        let bits = address
            .and_then(|addr| addr["prefixlen"].as_u64())
            .unwrap_or(24)
            .min(32) as u32;
        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0).to_be_bytes();
        let gateway = routes
            .iter()
            .find(|route| route["dev"] == name)
            .map(|route| ipv4(route["gateway"].as_str()))
            .unwrap_or_default();
        let description = if wifi {
            "Wi-Fi"
        } else if wired {
            "Ethernet"
        } else {
            "虚拟接口"
        };
        result.push(Adapter {
            id: name.into(),
            name: name.into(),
            description: description.into(),
            mac,
            addresses: [local, mask, gateway, dns],
            wifi,
            wired,
            up,
        });
    }
    result.sort_by(|a, b| {
        (b.wired, b.wifi, b.up)
            .cmp(&(a.wired, a.wifi, a.up))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(result)
}

pub fn file_version(path: &Path) -> Result<(u8, u8)> {
    let bytes = fs::read(path)?;
    let version = pelite::PeFile::from_bytes(&bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .resources()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .version_info()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .fixed()
        .context("8021x.exe 不包含可用的文件版本")?
        .dwFileVersion;
    Ok((version.Major.try_into()?, version.Minor.try_into()?))
}

pub fn client_path(folder: &Path, configured: &str) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        return Some(folder.join(configured));
    }
    ["8021x.exe", "Ruijie Supplicant/8021x.exe"]
        .into_iter()
        .map(|p| folder.join(p))
        .find(|p| p.is_file())
}

pub fn use_relative(folder: &Path, path: &Path) -> String {
    path.strip_prefix(folder)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

pub fn autostart(_folder: &Path, enabled: bool) -> Result<()> {
    let path = config_home()?.join("autostart/fucknet.desktop");
    if enabled {
        fs::create_dir_all(path.parent().context("未找到自启目录")?)?;
        let core = std::env::current_exe()?.with_file_name("mhcore");
        let core = core.to_str().context("自启路径不是有效的 UTF-8")?;
        if core.contains(['\n', '\r']) {
            bail!("自启路径不能包含换行");
        }
        let escaped = core
            .replace('\\', r"\\\\")
            .replace('"', r#"\\""#)
            .replace('`', r"\\`")
            .replace('$', r"\\$")
            .replace('%', "%%");
        fs::write(
            path,
            format!(
                "[Desktop Entry]\nType=Application\nName=FuckNet\nExec=\"{escaped}\" --autostart\n"
            ),
        )?;
    } else if let Err(error) = fs::remove_file(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

pub fn config_home() -> Result<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".config")))
        .context("无法定位用户配置目录")
}

pub fn launch(target: impl AsRef<OsStr>, _elevate: bool, _wait: bool) -> Result<()> {
    Command::new("/usr/bin/xdg-open")
        .arg(target.as_ref())
        .spawn()?;
    Ok(())
}

pub fn ip_text(bytes: [u8; 4]) -> String {
    Ipv4Addr::from(bytes).to_string()
}

pub fn dhcp_command(name: &str, command: &str) -> Command {
    if command.is_empty() || command.eq_ignore_ascii_case("ipconfig /renew") {
        let mut child = Command::new("/usr/bin/nmcli");
        child.args(["--wait", "15", "device", "reapply", name]);
        child
    } else {
        let mut child = Command::new("/bin/sh");
        child.args(["-c", command]);
        child
    }
}
