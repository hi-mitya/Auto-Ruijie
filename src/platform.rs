use anyhow::{Context, Result, bail};
use std::{
    ffi::{CStr, OsStr, OsString},
    io,
    net::Ipv4Addr,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_CANCELLED, ERROR_NO_DATA},
    NetworkManagement::{
        IpHelper::*,
        Ndis::{
            IfOperStatusUp, NdisPhysicalMediumBluetooth as MEDIUM_BLUETOOTH,
            NdisPhysicalMediumNative802_11 as MEDIUM_WIFI_NATIVE,
            NdisPhysicalMediumWirelessLan as MEDIUM_WIFI,
            NdisPhysicalMediumWirelessWan as MEDIUM_WWAN,
        },
    },
    Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS},
    Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    },
    System::SystemInformation::GetSystemDirectoryW,
    System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    UI::{
        Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
};

pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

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

fn ipv4(address: SOCKET_ADDRESS) -> Option<[u8; 4]> {
    if address.lpSockaddr.is_null() || address.iSockaddrLength < size_of::<SOCKADDR_IN>() as i32 {
        return None;
    }
    unsafe {
        ((*address.lpSockaddr).sa_family == AF_INET).then(|| {
            (*address.lpSockaddr.cast::<SOCKADDR_IN>())
                .sin_addr
                .S_un
                .S_addr
                .to_ne_bytes()
        })
    }
}

unsafe fn read_wide(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let len = (0..).find(|i| unsafe { *ptr.add(*i) == 0 }).unwrap();
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

pub fn adapters() -> Result<Vec<Adapter>> {
    let mut size = 15_360u32;
    // Pointer-sized allocation ensures alignment for the API's linked structs.
    for _ in 0..3 {
        let mut data = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        let mut head = data.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_ALL_INTERFACES,
                null(),
                head,
                &mut size,
            )
        };
        match status {
            ERROR_BUFFER_OVERFLOW => continue,
            ERROR_NO_DATA => return Ok(vec![]),
            0 => {}
            value => return Err(io::Error::from_raw_os_error(value as i32).into()),
        }
        let mut result = Vec::new();
        unsafe {
            while let Some(adapter) = head.as_ref() {
                head = adapter.Next;
                if !matches!(adapter.IfType, 6 | 71)
                    || adapter.PhysicalAddressLength != 6
                    || adapter.AdapterName.is_null()
                {
                    continue;
                }
                let mut ip = [0; 4];
                let mut mask = [255, 255, 255, 0];
                let mut unicast = adapter.FirstUnicastAddress;
                while let Some(entry) = unicast.as_ref() {
                    unicast = entry.Next;
                    if let Some(bytes) = ipv4(entry.Address) {
                        ip = bytes;
                        mask = u32::MAX
                            .checked_shl(32 - u32::from(entry.OnLinkPrefixLength.min(32)))
                            .unwrap_or(0)
                            .to_be_bytes();
                        break;
                    }
                }
                let mut gateway = adapter.FirstGatewayAddress;
                let gateway = loop {
                    let Some(entry) = gateway.as_ref() else {
                        break [0; 4];
                    };
                    if let Some(bytes) = ipv4(entry.Address) {
                        break bytes;
                    }
                    gateway = entry.Next;
                };
                let mut dns = adapter.FirstDnsServerAddress;
                let dns = loop {
                    let Some(entry) = dns.as_ref() else {
                        break [0; 4];
                    };
                    if let Some(bytes) = ipv4(entry.Address) {
                        break bytes;
                    }
                    dns = entry.Next;
                };
                let id = CStr::from_ptr(adapter.AdapterName.cast())
                    .to_string_lossy()
                    .into_owned();
                let mut row = MIB_IF_ROW2 {
                    InterfaceLuid: adapter.Luid,
                    ..Default::default()
                };
                // HardwareInterface (bit 0) must be set and FilterInterface (bit 1) clear.
                let hardware = GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &mut row) == 0
                    && row.InterfaceAndOperStatusFlags._bitfield & 0b11 == 0b01;
                let wifi = adapter.IfType == 71
                    || matches!(row.PhysicalMediumType, MEDIUM_WIFI_NATIVE | MEDIUM_WIFI);
                result.push(Adapter {
                    id,
                    name: read_wide(adapter.FriendlyName),
                    description: read_wide(adapter.Description),
                    mac: adapter.PhysicalAddress[..6].try_into()?,
                    addresses: [ip, mask, gateway, dns],
                    wifi: hardware && wifi,
                    wired: hardware
                        && adapter.IfType == MIB_IF_TYPE_ETHERNET
                        && !wifi
                        && !matches!(row.PhysicalMediumType, MEDIUM_BLUETOOTH | MEDIUM_WWAN),
                    up: adapter.OperStatus == IfOperStatusUp,
                });
            }
        }
        result.sort_by(|a, b| {
            (a.wired, a.wifi, a.up)
                .cmp(&(b.wired, b.wifi, b.up))
                .reverse()
                .then_with(|| a.name.cmp(&b.name))
        });
        return Ok(result);
    }
    bail!("网卡列表持续变化，请重试");
}

pub fn file_version(path: &Path) -> Result<(u8, u8)> {
    let path = wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(path.as_ptr(), null_mut());
        if size == 0 {
            return Err(io::Error::last_os_error()).context("无法读取 8021x.exe 版本");
        }
        let mut data = vec![0u32; (size as usize).div_ceil(4)];
        if GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return Err(io::Error::last_os_error()).context("无法读取 8021x.exe 版本");
        }
        let mut block = null_mut();
        let mut len = 0;
        if VerQueryValueW(
            data.as_ptr().cast(),
            wide(r"\").as_ptr(),
            &mut block,
            &mut len,
        ) == 0
            || len < size_of::<VS_FIXEDFILEINFO>() as u32
            || block.is_null()
        {
            bail!("8021x.exe 不包含可用的文件版本");
        }
        let version = block
            .cast::<VS_FIXEDFILEINFO>()
            .read_unaligned()
            .dwFileVersionMS;
        Ok(((version >> 16).try_into()?, (version & 0xffff).try_into()?))
    }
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

pub fn autostart(folder: &Path, enabled: bool) -> Result<()> {
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const NAME: &str = "MentoHUST Portable";
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let exe = folder.join("core.exe");
    let mut command = OsString::from("\"");
    command.push(exe);
    command.push("\" --autostart");
    let missing_as_none = |error: io::Error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        }
    };
    let registered = match hkcu.open_subkey(RUN) {
        Ok(run) => run
            .get_value::<OsString, _>(NAME)
            .map(Some)
            .or_else(missing_as_none)?,
        Err(error) => missing_as_none(error)?,
    };
    if enabled && registered.as_ref() != Some(&command) {
        hkcu.create_subkey(RUN)?.0.set_value(NAME, &command)?;
    } else if !enabled && registered.as_ref() == Some(&command) {
        let run = hkcu.open_subkey_with_flags(RUN, winreg::enums::KEY_SET_VALUE)?;
        if let Err(error) = run.delete_value(NAME)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
    }
    Ok(())
}

pub fn installer(folder: &Path) -> Option<PathBuf> {
    std::fs::read_dir(folder)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| {
            let name = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            name.starts_with("npcap-") && name.ends_with(".exe") && p.is_file()
        })
        .min()
        .or_else(|| {
            let path = folder.join("npcap.exe");
            path.is_file().then_some(path)
        })
}

pub fn uninstaller() -> Option<(PathBuf, OsString)> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        for name in ["NpcapInst", "Npcap", "Npcap OEM"] {
            let path = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}");
            if let Ok(entry) = key.open_subkey_with_flags(path, KEY_READ | view)
                && let Ok(value) = entry.get_value::<String, _>("UninstallString")
                && let Some((path, args)) = uninstall_command(&value)
            {
                if path.is_absolute() && path.is_file() {
                    return Some((path, args));
                }
            }
        }
    }
    ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join("Npcap/uninstall.exe"))
        .find(|path| path.is_file())
        .map(|path| (path, OsString::new()))
}

fn uninstall_command(value: &str) -> Option<(PathBuf, OsString)> {
    let value = value.trim();
    let (path, args) = if let Some(quoted) = value.strip_prefix('"') {
        quoted.split_once('"')?
    } else {
        let end = value.to_ascii_lowercase().find(".exe")? + 4;
        value.split_at(end)
    };
    Some((PathBuf::from(path), OsString::from(args.trim_start())))
}

pub fn npcap_registered() -> bool {
    use windows_sys::Win32::{
        Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError},
        System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
            SERVICE_QUERY_STATUS,
        },
    };
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return uninstaller().is_some();
        }
        let service = OpenServiceW(manager, wide("npcap").as_ptr(), SERVICE_QUERY_STATUS);
        let absent = service.is_null() && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
        CloseServiceHandle(manager);
        if !service.is_null() {
            CloseServiceHandle(service);
        }
        !absent
    }
}

pub fn npcap_version() -> Result<String> {
    let version = crate::pcap::version()?;
    if !npcap_registered() {
        bail!("找到了 Npcap 文件，但驱动没注册。请重新安装 Npcap。");
    }
    Ok(version)
}

pub fn run_npcap_setup(path: &Path, args: &OsStr) -> Result<bool> {
    match shell_launch(path.as_os_str(), args, true, true) {
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(ERROR_CANCELLED as i32) =>
        {
            bail!("已取消，没有运行安装或卸载程序。");
        }
        result => result,
    }
}

pub fn launch(target: impl AsRef<OsStr>, elevate: bool, wait: bool) -> Result<()> {
    shell_launch(target.as_ref(), OsStr::new(""), elevate, wait).map(|_| ())
}

fn shell_launch(target: &OsStr, args: &OsStr, elevate: bool, wait: bool) -> Result<bool> {
    let directory = Path::new(target)
        .parent()
        .filter(|path| path.is_absolute())
        .map(wide);
    let target = wide(target);
    let args = wide(args);
    let verb = wide(if elevate { "runas" } else { "open" });
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | if wait { SEE_MASK_NOCLOSEPROCESS } else { 0 },
        lpVerb: verb.as_ptr(),
        lpFile: target.as_ptr(),
        lpParameters: args.as_ptr(),
        lpDirectory: directory.as_ref().map_or(null(), |path| path.as_ptr()),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if wait {
            if info.hProcess.is_null() {
                bail!("Windows 没返回安装程序的进程，无法确认操作结果。");
            }
            let waited = WaitForSingleObject(info.hProcess, INFINITE);
            let mut status = 0;
            let queried = GetExitCodeProcess(info.hProcess, &mut status);
            let error = io::Error::last_os_error();
            CloseHandle(info.hProcess);
            if waited != 0 || queried == 0 {
                return Err(error.into());
            }
            if !matches!(status, 0 | 1641 | 3010) {
                bail!("安装或卸载没完成（退出码 {status}）。");
            }
            return Ok(status != 0);
        }
    }
    Ok(false)
}

pub fn system_dir() -> PathBuf {
    let mut path = [0; 260];
    // GetSystemDirectoryW is in kernel32; use the real system directory, not the working directory.
    let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if len == 0 || len >= path.len() {
        return PathBuf::new();
    }
    PathBuf::from(OsString::from_wide(&path[..len]))
}

pub fn ip_text(bytes: [u8; 4]) -> String {
    Ipv4Addr::from(bytes).to_string()
}

pub fn npcap_service() -> &'static str {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return "无法读取驱动服务状态";
        }
        let service = OpenServiceW(manager, wide("npcap").as_ptr(), SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        if service.is_null() {
            return "无法打开 Npcap 服务";
        }
        let mut status = SERVICE_STATUS::default();
        let result = QueryServiceStatus(service, &mut status);
        CloseServiceHandle(service);
        match (result, status.dwCurrentState) {
            (0, _) => "无法读取驱动服务状态",
            (_, SERVICE_RUNNING) => "驱动运行中",
            _ => "驱动未运行",
        }
    }
}

pub fn dhcp_command(name: &str, command: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let mut child = if command.is_empty() || command.eq_ignore_ascii_case("ipconfig /renew") {
        let mut child = Command::new(system_dir().join("ipconfig.exe"));
        child.args(["/renew", name]);
        child
    } else {
        let mut child = Command::new(system_dir().join("cmd.exe"));
        child.args(["/D", "/C"]).raw_arg(command);
        child
    };
    child.creation_flags(0x0800_0000);
    child
}
