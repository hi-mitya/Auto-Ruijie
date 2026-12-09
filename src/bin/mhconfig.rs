#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::{Context, Result, bail};
use eframe::egui::{self, Color32, FontData, FontFamily, RichText, Vec2};
#[cfg(windows)]
use mentohust::engine;
use mentohust::{
    config::{Account, Config, LogLevel, Paths},
    platform::{self, Adapter},
    tray,
};
use std::{
    collections::HashMap,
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
const GOLDEN_RATIO: f32 = 1.618_034;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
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
    saved_accounts: Vec<Account>,
    adapters: Vec<Adapter>,
    page: Page,
    edited_account: usize,
    reveal: bool,
    show_all_adapters: bool,
    notices: HashMap<Page, (bool, String)>,
    npcap: String,
    #[cfg(windows)]
    npcap_installed: bool,
    job: Option<(Receiver<Result<String>>, bool, Page)>,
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
        let edited_account = config
            .active
            .filter(|&index| index < config.accounts.len())
            .unwrap_or(0);
        let saved_accounts = config.accounts.clone();
        let mut app = Self {
            paths,
            logo: ctx.load_texture(
                "fucknet-logo",
                egui::ColorImage::from_rgba_unmultiplied([64, 64], ICON),
                egui::TextureOptions::LINEAR,
            ),
            config,
            saved_accounts,
            notices: status
                .map(|notice| (Page::Accounts, notice))
                .into_iter()
                .collect(),
            adapters: vec![],
            page: Page::Accounts,
            edited_account,
            reveal: false,
            show_all_adapters: false,
            npcap: String::new(),
            #[cfg(windows)]
            npcap_installed: false,
            job: None,
            log: String::new(),
            follow_log: true,
            log_refresh: std::time::Instant::now(),
        };
        app.refresh();
        #[cfg(windows)]
        if !app.npcap_installed {
            app.page = Page::Diagnostics;
            app.report(Err(anyhow::anyhow!(
                "还没装 Npcap。先在这里装好，再去登录校园网。"
            )));
        }
        app
    }

    fn refresh(&mut self) {
        match platform::adapters() {
            Ok(adapters) => self.adapters = adapters,
            Err(error) => self.report(Err(error)),
        }
        #[cfg(windows)]
        let _ = self.refresh_npcap();
        #[cfg(target_os = "linux")]
        {
            self.npcap = mentohust::pcap::version().unwrap_or_else(|error| error.to_string());
        }
        self.log = read_log(&self.paths.log).unwrap_or_else(|error| error.to_string());
    }

    #[cfg(windows)]
    fn refresh_npcap(&mut self) -> Result<String> {
        let result = platform::npcap_version();
        self.npcap_installed = result.is_ok() || platform::uninstaller().is_some();
        self.npcap = match &result {
            Ok(version) => format!("{version} · {}", platform::npcap_service()),
            Err(error) => error.to_string(),
        };
        result
    }

    fn report(&mut self, result: Result<String>) {
        self.report_on(self.page, result);
    }

    fn report_on(&mut self, page: Page, result: Result<String>) {
        self.notices.insert(
            page,
            match result {
                Ok(message) => (true, message),
                Err(error) => (false, format!("{error:#}")),
            },
        );
    }

    fn connect(&mut self) {
        if self.job.is_some() {
            return;
        }
        #[cfg(windows)]
        if self.config.enable && self.refresh_npcap().is_err() {
            self.page = Page::Diagnostics;
            self.report(Err(anyhow::anyhow!(
                "要连校园网，得先装好 Npcap。装完再回来试试。"
            )));
            return;
        }
        self.select_login_adapter();
        if self.config.enable && !self.has_configured_adapter() {
            self.page = Page::Network;
            self.report(Err(anyhow::anyhow!("先选一下要用的有线网卡或 Wi-Fi。")));
            return;
        }
        if self.edited_account < self.config.accounts.len() {
            self.config.active = Some(self.edited_account);
        }
        if let Err(error) = self
            .config
            .validate(true)
            .and_then(|()| self.config.save(&self.paths.config))
        {
            self.report(Err(error));
            return;
        }
        self.saved_accounts.clone_from(&self.config.accounts);
        let folder = self.paths.folder.clone();
        let auto_connect = self.config.auto_connect;
        self.start_job("正在保存并提交请求…", false, move || {
            tray::apply_or_start(&folder, &[]).context("配置存好了，但没能提交给后台")?;
            platform::autostart(&folder, auto_connect)
                .context("配置已提交，不过登录自启没能更新")?;
            Ok("配置存好了。实际连接结果看托盘提示或运行日志。".into())
        });
    }

    fn accounts(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.label(RichText::new("校园网登录").size(28.0).strong());
            ui.add_space(10.0);
            let submitted = self.account_editor(ui);
            ui.add_space(12.0);
            let width = ui.available_width();
            let clicked = ui
                .add_enabled_ui(self.job.is_none(), |ui| {
                    ui.add_sized([width, 42.0], connect_button()).clicked()
                })
                .inner;
            if clicked || submitted {
                self.connect();
            }
            self.status_label(ui);
        });
    }

    fn remove_account(&mut self, index: usize) -> Result<String> {
        if index < self.saved_accounts.len() {
            let mut saved = Config::load(&self.paths.config)?;
            if saved.accounts != self.saved_accounts {
                bail!("另一个窗口改过账号列表。重新打开登录页再试一下。");
            }
            saved.remove_account(index);
            saved.save(&self.paths.config)?;
            self.saved_accounts = saved.accounts;
        }
        self.config.remove_account(index);
        if index < self.edited_account {
            self.edited_account -= 1;
        } else if index == self.edited_account {
            self.edited_account = self.config.active.unwrap_or(self.config.accounts.len());
            self.reveal = false;
        }
        Ok("已移除这个账号，当前连接不受影响。".into())
    }

    fn account_editor(&mut self, ui: &mut egui::Ui) -> bool {
        let index = self.edited_account;
        let mut draft = Account::default();
        let mut choose = None;
        let mut remove = None;
        let user = ui.label("用户名");
        let width = ui.available_width();
        let submitted = ui
            .push_id(index, |ui| {
                ui.horizontal(|ui| {
                    let account = self.config.accounts.get_mut(index).unwrap_or(&mut draft);
                    let field_width = width - 38.0 - ui.spacing().item_spacing.x;
                    ui.add_sized(
                        [field_width, 38.0],
                        input(&mut account.username).hint_text("校园网用户名"),
                    )
                    .labelled_by(user.id);
                    let menu = ui
                        .add_sized([38.0, 38.0], egui::Button::new("").corner_radius(6))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text("切换、新增或移除账号");
                    menu.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "账号菜单")
                    });
                    let center = menu.rect.center();
                    let stroke =
                        egui::Stroke::new(1.8_f32, ui.style().interact(&menu).fg_stroke.color);
                    ui.painter().add(egui::Shape::line(
                        vec![
                            center + egui::vec2(-5.0, -2.5),
                            center + egui::vec2(0.0, 2.5),
                            center + egui::vec2(5.0, -2.5),
                        ],
                        stroke,
                    ));
                    egui::Popup::menu(&menu)
                        .align(egui::RectAlign::BOTTOM_END)
                        .gap(4.0)
                        .width((width - 8.0).max(160.0))
                        .show(|ui| {
                            egui::ScrollArea::vertical()
                                .max_height(220.0)
                                .show(ui, |ui| {
                                    for (row, account) in self.config.accounts.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            let delete_width = 34.0;
                                            let label_width = ui.available_width()
                                                - delete_width
                                                - ui.spacing().item_spacing.x;
                                            if ui
                                                .add_sized(
                                                    [label_width, 32.0],
                                                    egui::Button::selectable(
                                                        row == index,
                                                        account_name(account),
                                                    )
                                                    .truncate(),
                                                )
                                                .clicked()
                                            {
                                                choose = Some(row);
                                            }
                                            let name = format!("移除 {}", account_name(account));
                                            let delete = ui
                                                .add_sized(
                                                    [delete_width, 32.0],
                                                    egui::Button::new("").frame(false),
                                                )
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text(&name);
                                            delete.widget_info(|| {
                                                egui::WidgetInfo::labeled(
                                                    egui::WidgetType::Button,
                                                    true,
                                                    &name,
                                                )
                                            });
                                            let center = delete.rect.center();
                                            let painter = ui.painter();
                                            if delete.hovered() || delete.has_focus() {
                                                painter.circle_filled(
                                                    center,
                                                    11.0,
                                                    Color32::from_rgb(251, 232, 233),
                                                );
                                            }
                                            let stroke = egui::Stroke::new(1.7_f32, ERROR);
                                            for offset in
                                                [egui::vec2(4.5, 4.5), egui::vec2(4.5, -4.5)]
                                            {
                                                painter.line_segment(
                                                    [center - offset, center + offset],
                                                    stroke,
                                                );
                                            }
                                            if delete.clicked() {
                                                remove = Some(row);
                                            }
                                        });
                                    }
                                });
                            if ui.button("＋ 新账号").clicked() {
                                choose = Some(self.config.accounts.len());
                            }
                        });
                });
                let password = ui
                    .horizontal(|ui| {
                        let label = ui.label("密码");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.checkbox(&mut self.reveal, "显示");
                        });
                        label
                    })
                    .inner;
                let account = self.config.accounts.get_mut(index).unwrap_or(&mut draft);
                let field = ui
                    .add_sized(
                        [width, 38.0],
                        input(&mut account.password).password(!self.reveal),
                    )
                    .labelled_by(password.id)
                    .on_hover_text("密码明文保存在便携配置中。");
                field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter))
            })
            .inner;
        if let Some(row) = remove {
            if self.job.is_none() {
                let result = self.remove_account(row);
                self.report(result);
            }
            return false;
        }
        if let Some(row) = choose {
            self.edited_account = row;
            self.reveal = false;
            return false;
        }
        if !draft.username.is_empty() || !draft.password.is_empty() {
            self.edited_account = self.config.accounts.len();
            self.config.accounts.push(draft);
        }
        submitted
    }

    fn status_label(&mut self, ui: &mut egui::Ui) {
        if let Some((success, message)) = self.notices.get(&self.page) {
            let dismiss = ui.button("关闭提示").clicked();
            ui.label(
                RichText::new(message)
                    .small()
                    .color(if *success { MUTED } else { ERROR }),
            );
            if dismiss {
                self.notices.remove(&self.page);
            }
        }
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
            ui.horizontal(|ui| {
                ui.label("运行日志");
                let levels = [
                    (LogLevel::Off, "关闭"),
                    (LogLevel::Basic, "简要"),
                    (LogLevel::Detailed, "详细"),
                ];
                let label = levels
                    .iter()
                    .find(|(level, _)| *level == self.config.log_level)
                    .map_or("简要", |(_, label)| *label);
                egui::ComboBox::from_id_salt("log_level")
                    .selected_text(label)
                    .show_ui(ui, |ui| {
                        for (level, label) in levels {
                            ui.selectable_value(&mut self.config.log_level, level, label);
                        }
                    })
                    .response
                    .on_hover_text("点击「保存并连接」应用；只改日志级别不会中断已建立的连接。");
            });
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
    fn start_job(
        &mut self,
        message: &str,
        refresh: bool,
        work: impl FnOnce() -> Result<String> + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        self.job = Some((receiver, refresh, self.page));
        self.report(Ok(message.into()));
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
                    let install_label = if self.npcap_installed { "重新安装 Npcap" } else { "安装 Npcap" };
                    if ui.button(install_label).clicked() {
                        let path = platform::installer(&self.paths.folder).or_else(|| {
                            rfd::FileDialog::new()
                                .set_title("选择官方 Npcap 安装器")
                                .add_filter("安装程序", &["exe"])
                                .pick_file()
                        });
                        if let Some(path) = path {
                            let folder = self.paths.folder.clone();
                            self.start_job("等 Npcap 安装程序完成…", true, move || {
                                tray::stop_for_driver_change(&folder)?;
                                if platform::run_npcap_setup(&path, OsStr::new(""))? {
                                    return Ok("安装程序提示需要重启电脑。重启后再回来登录。".into());
                                }
                                platform::npcap_version().context("安装程序已退出，但 Npcap 还不能用")?;
                                Ok("Npcap 装好了，可以回登录页连校园网了。".into())
                            });
                        }
                    }
                    if ui.add_enabled(self.npcap_installed, egui::Button::new("卸载 Npcap")).clicked() {
                        if let Some((path, args)) = platform::uninstaller() {
                            let folder = self.paths.folder.clone();
                            self.start_job("等 Npcap 卸载程序完成…", true, move || {
                                tray::stop_for_driver_change(&folder)?;
                                if platform::run_npcap_setup(&path, &args)? {
                                    return Ok("卸载程序提示需要重启电脑，重启后再检查。".into());
                                }
                                if platform::npcap_registered() || platform::uninstaller().is_some() {
                                    bail!("Npcap 还在。可能取消了卸载，也可以重启电脑后再检查。");
                                }
                                Ok("Npcap 已卸载。要再连校园网，得先装回来。".into())
                            });
                        } else {
                            self.report(Err(anyhow::anyhow!(
                                "没找到卸载程序。可以到 Windows 设置的「已安装的应用」里卸载 Npcap。"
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
                    self.start_job("正在检查网卡…", false, move || {
                        engine::probe(&config, &folder)
                    });
                    #[cfg(target_os = "linux")]
                    self.start_job("正在检查网卡…", false, move || {
                        tray::probe(&folder, &config.interface_id)
                    });
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("试运行"))
                    .on_hover_text("使用已保存的配置认证一次，完成后发送 Logoff。")
                    .clicked()
                {
                    let result = tray::apply_or_start(&self.paths.folder, &[OsStr::new("--trial")]);
                    self.report(result.map(|()| "已启动试运行，结果请刷新日志。".into()));
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("试运行并抓包…"))
                    .clicked()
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
                self.report(open_log_file(&self.paths.log));
            }
            if ui
                .button("清空日志")
                .on_hover_text("清空当前日志和轮换备份，不影响连接")
                .clicked()
            {
                let result = clear_log_files(&self.paths.log);
                self.reload_log();
                self.report(result);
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
        if let Some((job, refresh, page)) = &self.job {
            let page = *page;
            match job.try_recv() {
                Ok(result) => {
                    let refresh = *refresh;
                    self.job = None;
                    if refresh {
                        self.refresh();
                    }
                    self.report_on(page, result);
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(250))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.job = None;
                    self.report_on(page, Err(anyhow::anyhow!("后台操作未完成")));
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
                    ui.horizontal(|ui| {
                        if self.page == Page::Network {
                            if ui
                                .add_enabled(self.job.is_none(), connect_button())
                                .clicked()
                            {
                                self.connect();
                            }
                        }
                        #[cfg(target_os = "linux")]
                        if self.page == Page::Diagnostics
                            && tray::is_running(&self.paths.folder)
                            && ui.button("断开校园网").clicked()
                        {
                            self.report(
                                tray::stop(&self.paths.folder)
                                    .map(|()| "已请求断开校园网。".into()),
                            );
                        }
                        self.status_label(ui);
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
                    ui.available_width().min(480.0)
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
                                    Page::Accounts => {
                                        ui.add_space(
                                            ((ui.available_height() - 300.0) * 0.5).max(0.0),
                                        );
                                        self.accounts(ui);
                                    }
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
fn connect_button() -> egui::Button<'static> {
    egui::Button::new(RichText::new("保存并连接").color(Color32::WHITE).strong())
        .fill(ACCENT)
        .stroke(egui::Stroke::NONE)
        .corner_radius(7)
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
fn clear_log_files(path: &Path) -> Result<String> {
    for file in [path.with_extension("previous.log"), path.to_owned()] {
        match std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&file)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("没能清空日志"),
        }
    }
    Ok("日志已清空。".into())
}

fn open_log_file(path: &Path) -> Result<String> {
    match path.metadata() {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => bail!("日志路径不是文件。"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("还没有日志文件。先连接一次校园网，再回来查看。");
        }
        Err(error) => return Err(error).context("没能读取日志文件"),
    }
    platform::launch(path, false, false).context("没能打开日志文件")?;
    Ok("已打开日志。".into())
}

fn read_log(path: &Path) -> Result<String> {
    const MAX_LINES: usize = 200;
    const MAX_BYTES: u64 = 96 * 1024;

    if !path.is_file() {
        return Ok(String::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(MAX_BYTES + 1)))?;
    let mut data = vec![];
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    let complete_lines = if len > MAX_BYTES {
        let Some(first_newline) = data.iter().position(|byte| *byte == b'\n') else {
            return Ok("末尾日志行超过预览上限，请打开文件查看。".into());
        };
        &data[first_newline + 1..]
    } else {
        &data[..]
    };
    let body = complete_lines.strip_suffix(b"\n").unwrap_or(complete_lines);
    let start = body
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, byte)| **byte == b'\n')
        .nth(MAX_LINES - 1)
        .map_or(0, |(index, _)| index + 1);
    Ok(String::from_utf8_lossy(&complete_lines[start..]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_at_most_two_hundred_lines_with_or_without_final_newline() -> Result<()> {
        let folder = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
        let file = folder.path().join("test.log");
        let entries = (1..=220)
            .map(|index| format!("第 {index} 行"))
            .collect::<Vec<_>>();
        for suffix in ["", "\n"] {
            std::fs::write(&file, format!("{}{suffix}", entries.join("\n")))?;
            let preview = read_log(&file)?;
            assert!(preview.lines().eq(entries[20..].iter().map(String::as_str)));
        }
        Ok(())
    }
}

fn main() {
    let result = (|| -> Result<()> {
        let paths = Paths::local()?;
        let options = eframe::NativeOptions {
            centered: true,
            viewport: egui::ViewportBuilder::default()
                .with_icon(egui::IconData {
                    rgba: ICON.to_vec(),
                    width: 64,
                    height: 64,
                })
                .with_inner_size([690.0, 690.0 / GOLDEN_RATIO])
                .with_min_inner_size([650.0, 650.0 / GOLDEN_RATIO]),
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
