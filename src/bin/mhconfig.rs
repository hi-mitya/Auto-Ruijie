#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::{Context, Result, bail};
use eframe::egui::{self, Color32, FontData, FontFamily, RichText, Vec2};
#[cfg(windows)]
use mentohust::engine;
use mentohust::{
    config::{Account, Config, Paths},
    pcap,
    platform::{self, Adapter},
    tray,
};
use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::mpsc::{self, Receiver},
    time::Duration,
};

const ICON: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fucknet.rgba"));
const ACCENT: Color32 = Color32::from_rgb(13, 92, 72);
const ACCENT_WASH: Color32 = Color32::from_rgb(222, 244, 233);
const INK: Color32 = Color32::from_rgb(24, 44, 41);
const MUTED: Color32 = Color32::from_rgb(77, 98, 93);
const CANVAS: Color32 = Color32::from_rgb(243, 247, 245);
const LINE: Color32 = Color32::from_rgb(211, 224, 217);
const ERROR: Color32 = Color32::from_rgb(157, 42, 47);

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Accounts,
    Network,
    Diagnostics,
    Logs,
}

struct App {
    paths: Paths,
    logo: egui::TextureHandle,
    config: Config,
    adapters: Vec<Adapter>,
    page: Page,
    edited_account: usize,
    reveal: bool,
    show_all_adapters: bool,
    status: Option<(bool, String)>,
    npcap: String,
    job: Option<Receiver<Result<String>>>,
    log: String,
    follow_log: bool,
    log_refresh: std::time::Instant,
}

impl App {
    fn new(ctx: &egui::Context, paths: Paths) -> Self {
        let mut fonts = egui::FontDefinitions::default();
        #[cfg(windows)]
        for family in ["msyh.ttc", "simhei.ttf", "simsun.ttc"] {
            let windows = platform::system_dir();
            if let Some(dir) = windows.parent()
                && let Ok(bytes) = std::fs::read(dir.join("Fonts").join(family))
            {
                fonts
                    .font_data
                    .insert("CJK".into(), FontData::from_owned(bytes).into());
                for font in [FontFamily::Proportional, FontFamily::Monospace] {
                    fonts.families.entry(font).or_default().push("CJK".into());
                }
                break;
            }
        }
        #[cfg(target_os = "linux")]
        if let Ok(output) = std::process::Command::new("/usr/bin/fc-match")
            .args(["-f", "%{file}", ":lang=zh-cn"])
            .output()
            && output.status.success()
            && let Ok(path) = String::from_utf8(output.stdout)
            && let Ok(bytes) = std::fs::read(path)
        {
            fonts
                .font_data
                .insert("CJK".into(), FontData::from_owned(bytes).into());
            for font in [FontFamily::Proportional, FontFamily::Monospace] {
                fonts.families.entry(font).or_default().push("CJK".into());
            }
        }
        ctx.set_fonts(fonts);
        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = CANVAS;
        visuals.window_fill = Color32::WHITE;
        visuals.selection.bg_fill = Color32::from_rgb(189, 231, 211);
        visuals.selection.stroke = egui::Stroke::new(1.0_f32, ACCENT);
        visuals.override_text_color = Some(INK);
        visuals.extreme_bg_color = Color32::from_rgb(247, 249, 252);
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, LINE);
        visuals.widgets.inactive.weak_bg_fill = Color32::WHITE;
        visuals.widgets.hovered.weak_bg_fill = ACCENT_WASH;
        visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT);
        ctx.set_visuals(visuals);
        ctx.style_mut(|style| {
            style.spacing.item_spacing = Vec2::new(10.0, 8.0);
            style.spacing.button_padding = Vec2::new(14.0, 7.0);
            style.spacing.interact_size.y = 31.0;
            for (kind, size) in [
                (egui::TextStyle::Body, 15.0),
                (egui::TextStyle::Button, 15.0),
                (egui::TextStyle::Small, 13.0),
            ] {
                style
                    .text_styles
                    .insert(kind, egui::FontId::proportional(size));
            }
        });
        let (config, status) = match Config::load(&paths.config) {
            Ok(config) => (config, None),
            Err(error) => (Config::default(), Some((false, format!("{error:#}")))),
        };
        let edited_account = config.active.unwrap_or(0);
        let mut app = Self {
            paths,
            logo: ctx.load_texture(
                "fucknet-logo",
                egui::ColorImage::from_rgba_unmultiplied([64, 64], ICON),
                egui::TextureOptions::LINEAR,
            ),
            config,
            status,
            adapters: vec![],
            page: Page::Accounts,
            edited_account,
            reveal: false,
            show_all_adapters: false,
            npcap: String::new(),
            job: None,
            log: String::new(),
            follow_log: true,
            log_refresh: std::time::Instant::now(),
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        match platform::adapters() {
            Ok(adapters) => self.adapters = adapters,
            Err(error) => self.status = Some((false, format!("{error:#}"))),
        }
        self.npcap = match pcap::version() {
            #[cfg(windows)]
            Ok(version) => format!("{version} · {}", platform::npcap_service()),
            #[cfg(target_os = "linux")]
            Ok(version) => version,
            Err(error) => error.to_string(),
        };
        self.log = read_log(&self.paths.log).unwrap_or_else(|error| error.to_string());
    }

    fn report(&mut self, result: Result<String>) {
        self.status = Some(match result {
            Ok(message) => (true, message),
            Err(error) => (false, format!("{error:#}")),
        });
    }

    fn save_config(&self, connect: bool) -> Result<String> {
        self.config.validate(connect)?;
        if connect
            && self.config.enable
            && !self.adapters.iter().any(|a| {
                a.supports_authentication() && a.id.eq_ignore_ascii_case(&self.config.interface_id)
            })
        {
            bail!("请选择本机的有线网卡或 Wi-Fi。");
        }
        self.config.save(&self.paths.config)?;
        let startup = platform::autostart(&self.paths.folder, self.config.auto_connect);
        let message = if connect {
            let running = tray::is_running(&self.paths.folder);
            tray::apply_or_start(&self.paths.folder, &[]).context("配置已保存，但无法请求连接")?;
            if running {
                "已请求应用配置。"
            } else {
                "已请求启动。请在右下角通知区或 ^ 菜单查看状态。"
            }
        } else {
            "已保存，当前连接不变。"
        };
        if let Err(error) = startup {
            bail!("{message} 但未能更新登录自启：{error:#}");
        }
        Ok(message.into())
    }

    fn import(&mut self) -> Result<String> {
        let Some(path) = rfd::FileDialog::new()
            .set_title("导入旧版 JSON 或 OpenWrt 配置")
            .pick_file()
        else {
            return Ok("未导入配置。".into());
        };
        let (mut config, hint) = Config::import(&path)?;
        if config.interface_id.is_empty() && !hint.is_empty() {
            let mut matches = self.adapters.iter().filter(|a| {
                a.supports_authentication()
                    && (a.name.eq_ignore_ascii_case(&hint)
                        || a.description.eq_ignore_ascii_case(&hint))
            });
            if let (Some(adapter), None) = (matches.next(), matches.next()) {
                config.interface_id = adapter.id.clone();
            }
        }
        if !config.client_exe.is_empty() && !self.paths.folder.join(&config.client_exe).is_file() {
            config.client_exe.clear();
        }
        if self.config.accounts.is_empty() {
            self.config = config;
        } else {
            let offset = self.config.accounts.len();
            let old_accounts = std::mem::take(&mut self.config.accounts);
            config.accounts.splice(..0, old_accounts);
            config.active = config.active.map(|i| i + offset).or(self.config.active);
            self.config = config;
        }
        self.edited_account = self.config.active.unwrap_or(0);
        Ok("已载入旧配置，检查网卡后再保存。".into())
    }

    fn accounts(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.label(RichText::new("校园网登录").size(25.0).strong());
            ui.add_space(3.0);
            let previous = self.edited_account;
            if !self.config.accounts.is_empty() {
                ui.horizontal(|ui| {
                    let caption = ui.label("账号");
                    let selected = self
                        .config
                        .accounts
                        .get(previous)
                        .map(account_name)
                        .unwrap_or("新账号");
                    egui::ComboBox::from_id_salt("saved_accounts")
                        .width((ui.available_width() - 84.0).max(120.0))
                        .truncate()
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for (index, account) in self.config.accounts.iter().enumerate() {
                                ui.selectable_value(
                                    &mut self.edited_account,
                                    index,
                                    account_name(account),
                                );
                            }
                        })
                        .response
                        .labelled_by(caption.id);
                    if ui.button("新增").clicked() {
                        self.edited_account = self.config.accounts.len();
                        self.config.accounts.push(Account::default());
                    }
                });
            }
            if self.edited_account != previous {
                self.reveal = false;
            }
            let submitted = self.account_editor(ui);
            ui.add_space(4.0);
            let width = ui.available_width();
            let connect =
                egui::Button::new(RichText::new("保存并连接").color(Color32::WHITE).strong())
                    .fill(ACCENT)
                    .stroke(egui::Stroke::NONE)
                    .corner_radius(7);
            if ui.add_sized([width, 36.0], connect).clicked() || submitted {
                self.select_login_adapter();
                if self.edited_account < self.config.accounts.len() {
                    self.config.active = Some(self.edited_account);
                }
                self.report(self.save_config(true));
            }

            ui.horizontal_wrapped(|ui| {
                #[cfg(target_os = "linux")]
                if tray::is_running(&self.paths.folder) && ui.button("断开").clicked() {
                    self.report(tray::stop(&self.paths.folder).map(|()| "已请求断开。".into()));
                }
                if ui.button("仅保存").clicked() {
                    if self.config.active.is_none()
                        && self.edited_account < self.config.accounts.len()
                    {
                        self.config.active = Some(self.edited_account);
                    }
                    self.report(self.save_config(false));
                }
                if ui.button("导入…").on_hover_text("导入旧配置").clicked() {
                    let result = self.import();
                    self.reveal = false;
                    self.report(result);
                }
                if !self.has_configured_adapter() && ui.button("选择网卡").clicked() {
                    self.page = Page::Network;
                }
                if self.edited_account < self.config.accounts.len()
                    && ui
                        .add(
                            egui::Button::new(RichText::new("移除账号").small().color(ERROR))
                                .frame(false),
                        )
                        .clicked()
                {
                    let index = self.edited_account;
                    self.config.accounts.remove(index);
                    self.config.active =
                        self.config
                            .active
                            .and_then(|active| match active.cmp(&index) {
                                std::cmp::Ordering::Less => Some(active),
                                std::cmp::Ordering::Equal => None,
                                std::cmp::Ordering::Greater => Some(active - 1),
                            });
                    self.edited_account = self
                        .config
                        .active
                        .unwrap_or(index.min(self.config.accounts.len().saturating_sub(1)));
                    self.reveal = false;
                }
            });
            if let Some((success, message)) = &self.status {
                ui.label(RichText::new(message).small().color(if *success {
                    MUTED
                } else {
                    ERROR
                }));
            }
        });
    }

    fn account_editor(&mut self, ui: &mut egui::Ui) -> bool {
        let index = self.edited_account;
        let mut draft = Account::default();
        let account = self.config.accounts.get_mut(index).unwrap_or(&mut draft);
        let submitted = ui
            .push_id(index, |ui| {
                let width = ui.available_width();
                let user = ui.label("用户名");
                ui.add_sized(
                    [width, 32.0],
                    input(&mut account.username).hint_text("校园网用户名"),
                )
                .labelled_by(user.id);
                let password = ui
                    .horizontal(|ui| {
                        let label = ui.label("密码");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.checkbox(&mut self.reveal, "显示");
                        });
                        label
                    })
                    .inner;
                let password_field = ui
                    .add_sized(
                        [width, 32.0],
                        input(&mut account.password).password(!self.reveal),
                    )
                    .labelled_by(password.id)
                    .on_hover_text("密码明文保存在便携配置中。");
                password_field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter))
            })
            .inner;
        if !draft.username.is_empty() || !draft.password.is_empty() {
            self.edited_account = self.config.accounts.len();
            self.config.accounts.push(draft);
        }
        submitted
    }

    fn has_configured_adapter(&self) -> bool {
        self.adapters.iter().any(|a| {
            a.supports_authentication() && a.id.eq_ignore_ascii_case(&self.config.interface_id)
        })
    }

    fn select_login_adapter(&mut self) {
        if !self.config.interface_id.is_empty() {
            return;
        }
        let mut online = self
            .adapters
            .iter()
            .filter(|a| a.supports_authentication() && a.up);
        if let (Some(adapter), None) = (online.next(), online.next()) {
            self.config.interface_id = adapter.id.clone();
        }
    }
    fn network(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "认证网卡");
            egui::Grid::new("connection")
                .min_col_width(110.0)
                .show(ui, |ui| {
                    ui.label("网络接口");
                    ui.horizontal(|ui| {
                        let selected = self.adapters.iter().find(|a| {
                            a.supports_authentication()
                                && a.id.eq_ignore_ascii_case(&self.config.interface_id)
                        });
                        let label = selected.map(|a| a.name.as_str()).unwrap_or(
                            if self.config.interface_id.is_empty() {
                                "请选择有线网卡或 Wi-Fi"
                            } else {
                                "原网卡不可用，请重新选择"
                            },
                        );
                        egui::ComboBox::from_id_salt("adapter")
                            .width(234.0)
                            .selected_text(label)
                            .show_ui(ui, |ui| {
                                for adapter in
                                    self.adapters.iter().filter(|a| a.supports_authentication())
                                {
                                    ui.selectable_value(
                                        &mut self.config.interface_id,
                                        adapter.id.clone(),
                                        format!(
                                            "{} · {} · {}",
                                            adapter.name,
                                            if adapter.wifi { "Wi-Fi" } else { "有线" },
                                            if adapter.up { "在线" } else { "未连接" }
                                        ),
                                    )
                                    .on_hover_text(&adapter.description);
                                }
                            });
                        if ui.button("刷新").clicked() {
                            self.refresh();
                        }
                    });
                    ui.end_row();
                    choice(
                        ui,
                        "DHCP 模式",
                        &mut self.config.dhcp_mode,
                        &[
                            "不使用 DHCP",
                            "DHCP 后二次认证",
                            "认证后 DHCP",
                            "认证前 DHCP",
                        ],
                    );
                });
            if !self.adapters.iter().any(Adapter::supports_authentication) {
                ui.label(
                    RichText::new("未找到实体有线或无线网卡。接入网卡后可点击刷新。").color(MUTED),
                );
            } else if self
                .adapters
                .iter()
                .any(|a| a.wifi && a.id.eq_ignore_ascii_case(&self.config.interface_id))
            {
                ui.label(
                    RichText::new("先在系统中连接校园网 Wi-Fi，再用此网卡认证。")
                        .small()
                        .color(MUTED),
                );
            }
        });
        card(ui, |ui| {
            section(ui, "运行方式");
            ui.checkbox(&mut self.config.enable, "启用认证");
            ui.checkbox(&mut self.config.wifi_guard, "Wi-Fi 在线时暂停有线认证");
            ui.checkbox(&mut self.config.auto_connect, "登录后启动")
                .on_hover_text("程序移动或 U 盘盘符变化后，需要重新保存配置。");
        });
        card(ui, |ui| {
            egui::CollapsingHeader::new(RichText::new("高级设置").size(18.0).strong()).show(
                ui,
                |ui| {
                    let cfg = &mut self.config;
                    egui::Grid::new("advanced")
                        .min_col_width(136.0)
                        .show(ui, |ui| {
                            choice(
                                ui,
                                "认证模式",
                                &mut cfg.multicast_address,
                                &["标准组播", "锐捷组播", "CERNET"],
                            );
                            field(ui, "客户端版本", &mut cfg.version);
                            ui.label("官方 8021x.exe");
                            ui.horizontal(|ui| {
                                ui.add_sized([200.0, 34.0], input(&mut cfg.client_exe));
                                if ui.button("浏览…").clicked()
                                    && let Some(path) = rfd::FileDialog::new()
                                        .add_filter("Windows 程序", &["exe"])
                                        .pick_file()
                                {
                                    cfg.client_exe =
                                        platform::use_relative(&self.paths.folder, &path);
                                }
                            });
                            ui.end_row();
                            number(ui, "认证超时（秒）", &mut cfg.timeout);
                            number(ui, "心跳间隔（秒）", &mut cfg.interval);
                            number(ui, "重连等待（秒）", &mut cfg.wait);
                            ui.label("认证失败上限");
                            ui.add_sized([85.0, 34.0], egui::DragValue::new(&mut cfg.fail_number));
                            ui.end_row();
                            field(ui, "IP 地址", &mut cfg.ipaddr);
                            field(ui, "子网掩码", &mut cfg.mask);
                            field(ui, "网关", &mut cfg.gateway);
                            field(ui, "DNS", &mut cfg.dns);
                            field(ui, "诊断地址", &mut cfg.ping);
                            field(ui, "DHCP 命令", &mut cfg.dhcp_script);
                        });
                },
            );
        });
    }
    fn start_job(&mut self, work: impl FnOnce() -> Result<String> + Send + 'static) {
        let (sender, receiver) = mpsc::channel();
        self.job = Some(receiver);
        self.status = Some((true, "正在处理…".into()));
        std::thread::spawn(move || {
            let _ = sender.send(work());
        });
    }

    fn diagnostics(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(
                ui,
                if cfg!(windows) {
                    "Npcap 驱动"
                } else {
                    "libpcap"
                },
            );
            ui.label(&self.npcap);
            #[cfg(target_os = "linux")]
            if ui.button("刷新状态").clicked() {
                self.refresh();
            }
            #[cfg(windows)]
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(self.job.is_none(), |ui| {
                    if ui.button("安装 Npcap").clicked() {
                        let path = platform::installer(&self.paths.folder).or_else(|| {
                            rfd::FileDialog::new()
                                .set_title("选择官方 Npcap 安装器")
                                .add_filter("安装程序", &["exe"])
                                .pick_file()
                        });
                        if let Some(path) = path {
                            self.start_job(move || {
                                platform::launch(path, true, true)?;
                                Ok(format!("安装器已结束。{}", pcap::version()?))
                            });
                        }
                    }
                    if ui.button("卸载 Npcap").clicked() {
                        if tray::is_running(&self.paths.folder) {
                            self.report(Err(anyhow::anyhow!(
                                "请先从托盘退出守护程序，再卸载驱动。"
                            )));
                        } else if let Some(path) = platform::uninstaller() {
                            self.start_job(move || {
                                platform::launch(path, true, true)?;
                                if let Ok(version) = pcap::version() {
                                    bail!("卸载器已结束，但仍检测到 {version}");
                                }
                                Ok("卸载器已结束，已检测不到 Npcap。".into())
                            });
                        } else {
                            self.report(Err(anyhow::anyhow!(
                                "未找到 Npcap 卸载器，可在 Windows 的已安装应用中检查。"
                            )));
                        }
                    }
                    if ui.button("官方手动安装").clicked() {
                        self.report(
                            platform::launch("https://npcap.com/#download", false, false)
                                .map(|()| "已打开 Npcap 官网。".into()),
                        );
                    }
                    if ui.button("刷新状态").clicked() {
                        self.refresh();
                    }
                });
            });
        });
        card(ui, |ui| {
            section(ui, "网卡诊断");
            ui.checkbox(&mut self.show_all_adapters, "显示全部网络接口");
            let mut adapters = self
                .adapters
                .iter()
                .filter(|a| self.show_all_adapters || a.wired || a.wifi)
                .peekable();
            if adapters.peek().is_none() {
                ui.label(RichText::new("没有可显示的网卡").color(MUTED));
            }
            for adapter in adapters {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&adapter.name).strong());
                    let kind = if adapter.wired {
                        "有线"
                    } else if adapter.wifi {
                        "Wi-Fi"
                    } else {
                        "其他接口"
                    };
                    ui.label(
                        RichText::new(format!(
                            "{kind}  ·  {}  ·  {}",
                            if adapter.up { "在线" } else { "未连接" },
                            platform::ip_text(adapter.addresses[0])
                        ))
                        .color(MUTED),
                    );
                });
                ui.label(RichText::new(&adapter.description).small().color(MUTED))
                    .on_hover_text(&adapter.id);
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                let busy = self.job.is_some();
                if ui
                    .add_enabled(!busy, egui::Button::new("检测网卡"))
                    .clicked()
                {
                    let config = self.config.clone();
                    let folder = self.paths.folder.clone();
                    #[cfg(windows)]
                    self.start_job(move || engine::probe(&config, &folder));
                    #[cfg(target_os = "linux")]
                    self.start_job(move || tray::probe(&folder, &config.interface_id));
                }
                if ui
                    .button("试运行")
                    .on_hover_text("使用已保存的配置认证一次，完成后发送 Logoff。")
                    .clicked()
                {
                    let result = tray::apply_or_start(&self.paths.folder, &[OsStr::new("--trial")]);
                    self.report(result.map(|()| "已启动试运行，结果请刷新日志。".into()));
                }
                if ui.button("试运行并抓包…").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("PCAP", &["pcap"])
                        .set_file_name("mentohust.pcap")
                        .save_file()
                {
                    let result = tray::apply_or_start(
                        &self.paths.folder,
                        &[
                            OsStr::new("--trial"),
                            OsStr::new("--capture"),
                            path.as_os_str(),
                        ],
                    );
                    self.report(result.map(|()| "已启动试运行，仅记录 EAPOL 认证帧。".into()));
                }
            });
        });
    }

    fn logs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.follow_log, "跟随最新");
            if ui.button("刷新").clicked() {
                self.reload_log();
            }
            if ui.button("打开文件").clicked() {
                self.report(
                    platform::launch(&self.paths.log, false, false).map(|()| "已打开日志。".into()),
                );
            }
        });
        let height = ui.available_height().max(120.0);
        egui::Frame::new()
            .fill(Color32::WHITE)
            .stroke(egui::Stroke::new(1.0_f32, LINE))
            .corner_radius(8)
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("live_log")
                    .max_height(height - 26.0)
                    .auto_shrink([false; 2])
                    .stick_to_bottom(self.follow_log)
                    .show(ui, |ui| {
                        let log = if self.log.trim().is_empty() {
                            "暂无日志"
                        } else {
                            &self.log
                        };
                        ui.add(
                            egui::Label::new(RichText::new(log).monospace().size(13.0))
                                .selectable(true)
                                .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    });
            });
    }

    fn reload_log(&mut self) {
        self.log = read_log(&self.paths.log).unwrap_or_else(|error| error.to_string());
        self.log_refresh = std::time::Instant::now();
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.page == Page::Logs {
            if self.log_refresh.elapsed() >= Duration::from_secs(1) {
                self.reload_log();
            }
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        if let Some(job) = &self.job {
            match job.try_recv() {
                Ok(result) => {
                    self.job = None;
                    self.refresh();
                    self.report(result);
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(250))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.job = None;
                    self.report(Err(anyhow::anyhow!("后台操作未完成")));
                }
            }
        }
        egui::SidePanel::left("navigation")
            .exact_width(146.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(CANVAS)
                    .inner_margin(egui::Margin::symmetric(12, 22)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new((self.logo.id(), Vec2::splat(28.0))));
                    ui.label(RichText::new("FuckNet").size(19.0).strong());
                });
                ui.add_space(20.0);
                for (page, label) in [
                    (Page::Accounts, "登录"),
                    (Page::Network, "网络设置"),
                    (Page::Diagnostics, "诊断工具"),
                    (Page::Logs, "运行日志"),
                ] {
                    let active = self.page == page;
                    let text = RichText::new(label).color(if active { ACCENT } else { INK });
                    let button = egui::Button::new(text)
                        .fill(if active { ACCENT_WASH } else { CANVAS })
                        .stroke(egui::Stroke::NONE)
                        .corner_radius(7);
                    if ui.add_sized([ui.available_width(), 34.0], button).clicked() {
                        self.page = page;
                    }
                }
            });
        if self.page != Page::Accounts {
            egui::TopBottomPanel::bottom("actions")
                .frame(
                    egui::Frame::new()
                        .fill(Color32::WHITE)
                        .stroke(egui::Stroke::new(1.0_f32, LINE))
                        .inner_margin(egui::Margin::symmetric(24, 12)),
                )
                .show(ctx, |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let connect = egui::Button::new(
                            RichText::new("保存并连接").color(Color32::WHITE).strong(),
                        )
                        .fill(ACCENT)
                        .stroke(egui::Stroke::NONE)
                        .corner_radius(7);
                        if ui.add_sized([124.0, 38.0], connect).clicked() {
                            self.report(self.save_config(true));
                        }
                        if ui
                            .add_sized([72.0, 38.0], egui::Button::new("保存"))
                            .clicked()
                        {
                            self.report(self.save_config(false));
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            if let Some((success, message)) = &self.status {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(message).small().color(if *success {
                                            MUTED
                                        } else {
                                            ERROR
                                        }),
                                    )
                                    .wrap(),
                                );
                            }
                        });
                    });
                });
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(CANVAS)
                    .inner_margin(egui::Margin::same(24)),
            )
            .show(ctx, |ui| {
                let title = match self.page {
                    Page::Accounts => "校园网登录",
                    Page::Network => "网络设置",
                    Page::Diagnostics => "诊断工具",
                    Page::Logs => "运行日志",
                };
                let width = if self.page == Page::Logs {
                    ui.available_width()
                } else if self.page == Page::Accounts {
                    ui.available_width().min(390.0)
                } else {
                    ui.available_width().min(840.0)
                };
                let inset = (ui.available_width() - width) * 0.5;
                ui.horizontal_top(|ui| {
                    if inset > 0.0 {
                        ui.add_space((inset - ui.spacing().item_spacing.x).max(0.0));
                    }
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        if self.page != Page::Accounts {
                            ui.label(RichText::new(title).size(25.0).strong());
                            ui.add_space(4.0);
                        }
                        if self.page == Page::Logs {
                            self.logs(ui);
                            return;
                        }
                        egui::ScrollArea::vertical()
                            .auto_shrink([false; 2])
                            .show(ui, |ui| {
                                ui.set_max_width(width);
                                match self.page {
                                    Page::Accounts => self.accounts(ui),
                                    Page::Network => self.network(ui),
                                    Page::Diagnostics => self.diagnostics(ui),
                                    Page::Logs => unreachable!(),
                                }
                            });
                    });
                });
            });
    }
}
fn account_name(account: &Account) -> &str {
    if account.username.trim().is_empty() {
        "新账号"
    } else {
        &account.username
    }
}
fn card(ui: &mut egui::Ui, draw: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(Color32::WHITE)
        .corner_radius(12)
        .stroke(egui::Stroke::new(1.0_f32, LINE))
        .inner_margin(egui::Margin::same(15))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            draw(ui);
        });
    ui.add_space(7.0);
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title).size(18.0).strong());
}
fn field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.label(label);
    ui.add_sized([240.0, 34.0], input(value));
    ui.end_row();
}

fn input(value: &mut String) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(value).margin(egui::Margin::symmetric(10, 8))
}
fn number(ui: &mut egui::Ui, label: &str, value: &mut u64) {
    ui.label(label);
    ui.add_sized([85.0, 34.0], egui::DragValue::new(value).range(1..=86400));
    ui.end_row();
}
fn choice(ui: &mut egui::Ui, label: &str, value: &mut u8, choices: &[&str]) {
    ui.label(label);
    egui::ComboBox::from_id_salt(label)
        .selected_text(*choices.get(usize::from(*value)).unwrap_or(&"未选择"))
        .width(210.0)
        .show_ui(ui, |ui| {
            for (index, text) in choices.iter().enumerate() {
                ui.selectable_value(value, index as u8, *text);
            }
        });
    ui.end_row();
}
fn read_log(path: &Path) -> Result<String> {
    if !path.is_file() {
        return Ok(String::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(96 * 1024)))?;
    let mut data = vec![];
    file.take(96 * 1024).read_to_end(&mut data)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn main() {
    let result = (|| -> Result<()> {
        let paths = Paths::local()?;
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_icon(egui::IconData {
                    rgba: ICON.to_vec(),
                    width: 64,
                    height: 64,
                })
                .with_inner_size([710.0, 500.0])
                .with_min_inner_size([650.0, 430.0]),
            ..Default::default()
        };
        eframe::run_native(
            "FuckNet",
            options,
            Box::new(|context| {
                let mut app = App::new(&context.egui_ctx, paths);
                if std::env::args_os().any(|arg| arg == "--logs") {
                    app.page = Page::Logs;
                }
                Ok(Box::new(app))
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))
    })();
    if let Err(error) = result {
        tray::show_error(&error);
    }
}
