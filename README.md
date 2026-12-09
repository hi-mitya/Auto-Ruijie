# FuckNet

FuckNet 是一个使用 Rust 编写的锐捷校园网认证客户端。图形配置界面和后台守护程序分开运行，支持多账号、有线网卡和 Wi-Fi 网卡选择、运行日志及认证试运行。

<img width="993" height="741" alt="QQ_2026-12-09_12-19-57" src="https://github.com/user-attachments/assets/148bb2d4-8a92-4c42-86b6-620c4de10db1" />


| 平台 | 发布文件 | 收发后端 |
| --- | --- | --- |
| Windows 10/11 x64 | `FuckNet-Windows-x64.zip` | Npcap |
| Linux Mint 22.3 x86_64 | `fucknet_0.1.0_amd64.deb` | 系统 libpcap |

两个平台共享认证状态机和 pcap 接口。Linux 发布包已交叉构建并检查包结构，尚未在 Mint 实机或校园网完成端到端认证验证；建议先用实体有线网卡测试。

## 安装和使用

### Windows

1. 将 ZIP 解压到普通本地目录。未安装 Npcap 时，从 [Npcap 官网](https://npcap.com/)下载安装器，或在「诊断工具」中选择已下载的官方安装器。
2. 双击 `mhconfig.exe`，填写校园网账号并选择网卡，再点「保存并连接」。`mhcore.exe` 也可直接读取已有配置并在后台运行。
3. 从右下角通知区查看状态、重新连接或退出。如果图标被折叠，到 `^` 菜单查找。

### Linux Mint 22.3

在下载目录运行：

```bash
sudo apt install ./fucknet_0.1.0_amd64.deb
```

从应用菜单打开 **FuckNet**，或在终端运行 `fucknet`。不需要安装 Npcap。安装脚本只向守护程序授予 `CAP_NET_RAW`，图形界面仍以普通用户运行。如果桌面没有托盘支持，可在登录页断开连接。

默认 DHCP 方式要求接口由 NetworkManager 管理并配置为自动获取 IPv4。程序会重新应用连接、等待 IPv4，但不会强制重启链路或保证强制续租。无线测试前请先在系统中加入学校的 Wi-Fi；无线认证能否工作取决于学校的认证方式和网卡驱动。

### 配置和故障排查

- Windows 的配置和日志在便携程序目录中；Linux 默认在 `~/.config/fucknet/`（设置了 `XDG_CONFIG_HOME` 时使用其下的 `fucknet/`）。Linux 可用绝对路径 `FUCKNET_HOME` 指定数据目录。
- 旧版 `mhconfig.json` 可在登录页导入，也支持导入 OpenWrt UCI 配置。跨系统可沿用账号，但需重新选择网卡。
- 「仅保存」不会打断连接；「保存并连接」提交新配置，并在后台尝试认证。通知提示的是请求已提交，不代表认证已成功。
- 可先在诊断页「检测网卡」，再试运行或抓包。退出会尝试发送 Logoff。配置中的密码为明文，请勿上传个人配置、日志或抓包文件。
- 如果校园网需要原版客户端代码校验，可在高级设置自行选择官方 `8021x.exe`。FuckNet 只读取该文件，不运行它；此文件不包含在源码或发布包中。

## 从源码构建

需要 Rust 稳定版。以下命令在仓库根目录运行。

**Windows**（MSVC 工具链、Windows SDK、PowerShell 7）：

```powershell
rustup target add x86_64-pc-windows-msvc
pwsh -File ./build-portable.ps1
```

输出到 `dist/FuckNet Portable/`。默认只打包 FuckNet 的两个程序。需要制作带第三方文件的自用包时，脚本支持显式传入 `-NpcapInstaller` 和 `-RuijieClient`。

**Linux Mint 22.3 x86_64**（另外需要系统 C 工具链和 `dpkg-dev`）：

```bash
rustup target add x86_64-unknown-linux-gnu
bash ./build-linux.sh
```

输出为 `dist/fucknet_0.1.0_amd64.deb`。单元测试不依赖 Npcap 或锐捷官方客户端文件：

```text
cargo test --locked --all-features
```

## 源码和许可

`src/` 包含认证协议、pcap 封装、平台适配、守护程序和图形界面；`packaging/` 包含 Linux 安装元数据。项目源于 MentoHUST，协议兼容实现参考了 [MentoHUST 的 OpenWrt 移植](https://github.com/KyleRicardo/MentoHUST-OpenWrt-ipk)。许可见 [LICENSE](./LICENSE)。Npcap 和锐捷官方客户端是独立项目，不随此源码仓库分发。
