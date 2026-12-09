#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::{Context, Result, bail};
use mentohust::{
    config::{Config, Paths},
    engine::Options,
    tray,
};

fn main() -> std::process::ExitCode {
    let foreground = std::env::args_os()
        .any(|s| s == "--foreground" || s == "--help" || s == "-h" || s == "--probe-interface");
    if foreground {
        tray::attach_console();
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            if foreground {
                eprintln!("{error:#}");
            } else {
                tray::show_error(&error);
            }
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut options = Options::default();
    let mut autostart = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--foreground") => options.foreground = true,
            Some("--verbose") => options.verbose = true,
            Some("--capture") => {
                options.capture = Some(args.next().context("--capture 需要指定 .pcap 文件")?.into())
            }
            Some("--trial") => options.trial = true,
            Some("--apply") => options.apply_existing = true,
            #[cfg(target_os = "linux")]
            Some("--probe-interface") => {
                let name = args.next().context("缺少网卡名称")?;
                let name = name.to_str().context("网卡名称不是 UTF-8")?;
                let adapters = mentohust::platform::adapters()?;
                let adapter = adapters
                    .iter()
                    .find(|item| item.supports_authentication() && item.id == name)
                    .context("找不到此实体网卡")?;
                let _pcap = mentohust::pcap::Pcap::open(&adapter.id)?;
                println!("{}：已成功打开网卡；未发送认证帧", adapter.name);
                return Ok(());
            }
            Some("--autostart") => autostart = true,
            Some("--help" | "-h") => {
                println!("mhcore [--foreground] [--verbose] [--capture 文件.pcap] [--trial]");
                return Ok(());
            }
            _ => bail!("未知参数：{}", arg.to_string_lossy()),
        }
    }
    let paths = Paths::local()?;
    if autostart && !Config::load(&paths.config)?.auto_connect {
        return Ok(());
    }
    let show_startup_tip = !autostart && !options.foreground;
    tray::serve(paths, options, show_startup_tip)
}
