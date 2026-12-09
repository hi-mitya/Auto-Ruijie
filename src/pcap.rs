#[cfg(windows)]
use crate::platform::system_dir;
use anyhow::{Context, Result, bail};
use libloading::Library;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr::{null, null_mut},
};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

type Handle = *mut c_void;
type Open = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Handle;
type Close = unsafe extern "C" fn(Handle);
type Next = unsafe extern "C" fn(Handle, *mut *const Header, *mut *const u8) -> c_int;
type SendPacket = unsafe extern "C" fn(Handle, *const u8, c_int) -> c_int;
type GetError = unsafe extern "C" fn(Handle) -> *const c_char;
type SetNonblock = unsafe extern "C" fn(Handle, c_int, *mut c_char) -> c_int;
type Datalink = unsafe extern "C" fn(Handle) -> c_int;
type Compile = unsafe extern "C" fn(Handle, *mut Filter, *const c_char, c_int, u32) -> c_int;
type SetFilter = unsafe extern "C" fn(Handle, *mut Filter) -> c_int;
type FreeFilter = unsafe extern "C" fn(*mut Filter);

#[repr(C)]
struct Filter {
    length: u32,
    instructions: *mut c_void,
}

#[repr(C)]
struct Header {
    #[cfg(windows)]
    timestamp: [i32; 2],
    #[cfg(target_os = "linux")]
    timestamp: libc::timeval,
    captured: u32,
    original: u32,
}

struct Api {
    open: Open,
    close: Close,
    next: Next,
    send: SendPacket,
    error: GetError,
    nonblock: SetNonblock,
    datalink: Datalink,
    compile: Compile,
    filter: SetFilter,
    free_filter: FreeFilter,
    version: unsafe extern "C" fn() -> *const c_char,
    _library: Library,
}

impl Api {
    fn load() -> Result<Self> {
        unsafe {
            let library = load_library()?;
            let api = Self {
                open: *library.get(b"pcap_open_live\0")?,
                close: *library.get(b"pcap_close\0")?,
                next: *library.get(b"pcap_next_ex\0")?,
                send: *library.get(b"pcap_sendpacket\0")?,
                error: *library.get(b"pcap_geterr\0")?,
                nonblock: *library.get(b"pcap_setnonblock\0")?,
                datalink: *library.get(b"pcap_datalink\0")?,
                compile: *library.get(b"pcap_compile\0")?,
                filter: *library.get(b"pcap_setfilter\0")?,
                free_filter: *library.get(b"pcap_freecode\0")?,
                version: *library.get(b"pcap_lib_version\0")?,
                _library: library,
            };
            #[cfg(windows)]
            if !api.version().contains("Npcap") {
                bail!("当前加载的是 WinPcap，不是 Npcap");
            }
            Ok(api)
        }
    }

    fn version(&self) -> String {
        unsafe {
            CStr::from_ptr((self.version)())
                .to_string_lossy()
                .into_owned()
        }
    }
}

#[cfg(windows)]
fn load_library() -> Result<Library> {
    let system = system_dir();
    if !system.is_absolute() {
        bail!("无法定位 Windows 系统目录");
    }
    [system.join("Npcap/wpcap.dll"), system.join("wpcap.dll")]
        .into_iter()
        .find_map(|path| unsafe {
            libloading::os::windows::Library::load_with_flags(
                path,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
            .ok()
            .map(Library::from)
        })
        .context("没有加载到 Npcap，请先安装驱动")
}

#[cfg(target_os = "linux")]
fn load_library() -> Result<Library> {
    unsafe { Library::new("libpcap.so.0.8") }.context("没有加载到 libpcap；请安装 libpcap0.8t64")
}

pub fn version() -> Result<String> {
    Ok(Api::load()?.version())
}

pub struct Pcap {
    api: Api,
    handle: Handle,
}

impl Pcap {
    pub fn open(interface: &str) -> Result<Self> {
        let api = Api::load()?;
        #[cfg(windows)]
        let name = CString::new(format!(r"\Device\NPF_{interface}"))?;
        #[cfg(target_os = "linux")]
        let name = CString::new(interface)?;
        let mut error = [0; 256];
        unsafe {
            let handle = (api.open)(name.as_ptr(), 65535, 0, 100, error.as_mut_ptr());
            if handle.is_null() {
                bail!(
                    "无法打开网卡：{}",
                    CStr::from_ptr(error.as_ptr()).to_string_lossy()
                );
            }
            let pcap = Self { api, handle };
            if (pcap.api.datalink)(handle) != 1 {
                bail!("该网卡不是以太网链路");
            }
            if (pcap.api.nonblock)(handle, 1, error.as_mut_ptr()) < 0 {
                bail!(
                    "无法设置非阻塞抓包：{}",
                    CStr::from_ptr(error.as_ptr()).to_string_lossy()
                );
            }
            let mut filter = Filter {
                length: 0,
                instructions: null_mut(),
            };
            if (pcap.api.compile)(
                handle,
                &mut filter,
                c"ether proto 0x888e".as_ptr(),
                1,
                u32::MAX,
            ) < 0
            {
                return Err(pcap.error());
            }
            let result = (pcap.api.filter)(handle, &mut filter);
            (pcap.api.free_filter)(&mut filter);
            if result < 0 {
                return Err(pcap.error());
            }
            Ok(pcap)
        }
    }

    fn error(&self) -> anyhow::Error {
        let message = unsafe { CStr::from_ptr((self.api.error)(self.handle)).to_string_lossy() };
        anyhow::anyhow!("pcap：{message}")
    }

    pub fn send(&self, packet: &[u8]) -> Result<()> {
        if unsafe { (self.api.send)(self.handle, packet.as_ptr(), packet.len().try_into()?) } < 0 {
            return Err(self.error());
        }
        Ok(())
    }

    pub fn receive(&mut self) -> Result<Option<&[u8]>> {
        let mut header = null();
        let mut data = null();
        match unsafe { (self.api.next)(self.handle, &mut header, &mut data) } {
            1 if !header.is_null() && !data.is_null() => {
                let len = unsafe { (*header).captured };
                Ok(Some(unsafe {
                    std::slice::from_raw_parts(data, len as usize)
                }))
            }
            0 => Ok(None),
            _ => Err(self.error()),
        }
    }
}

impl Drop for Pcap {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_header_layout_places_lengths_after_timeval() {
        #[cfg(windows)]
        assert_eq!(std::mem::offset_of!(Header, captured), 8);
        #[cfg(target_os = "linux")]
        assert_eq!(
            std::mem::offset_of!(Header, captured),
            size_of::<libc::timeval>()
        );
        assert_eq!(
            std::mem::offset_of!(Header, original),
            std::mem::offset_of!(Header, captured) + 4
        );
    }
}
