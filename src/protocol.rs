use anyhow::{Context, Result, bail};
use std::{fs, path::Path};

include!("templates.rs");

pub type Mac = [u8; 6];
pub const STANDARD: Mac = [1, 0x80, 0xc2, 0, 0, 3];
pub const RUIJIE: Mac = [1, 0xd0, 0xf8, 0, 0, 3];

pub fn version(value: &str) -> Result<(u8, u8)> {
    let (major, minor) = value.split_once('.').unwrap_or((value, "0"));
    Ok((
        major.parse().context("客户端主版本无效")?,
        minor.parse().context("客户端次版本无效")?,
    ))
}

fn encode(value: u8) -> u8 {
    !value.reverse_bits()
}

pub fn fill(version: (u8, u8), dhcp: u8, addresses: [[u8; 4]; 4], mac: Mac) -> Result<Vec<u8>> {
    let modern = version != (0, 0);
    let mut data = vec![0; if modern { 0x1d7 } else { 0x80 }];
    data[2..4].copy_from_slice(&[0x13, 0x11]);
    data[4] = u8::from(dhcp != 0);
    for (slot, bytes) in data[5..21].as_chunks_mut::<4>().0.iter_mut().zip(addresses) {
        *slot = bytes;
    }
    let mut crc = 0u16;
    for byte in &data[..21] {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    data[21..23].copy_from_slice(&crc.to_be_bytes());
    data[..23].iter_mut().for_each(|byte| *byte = encode(*byte));
    let template = if modern {
        WINDOWS_TEMPLATE
    } else {
        XRGSU_TEMPLATE
    };
    data[23..23 + template.len()].copy_from_slice(template);
    if modern {
        data[0x3b] = version.0;
        data[0x3c] = version.1;
        property(&mut data, 0x2d, &mac)?;
    }
    property(&mut data, 0x18, &[u8::from(dhcp == 1)])?;
    Ok(data)
}

fn property(fill: &mut [u8], kind: u8, value: &[u8]) -> Result<()> {
    let mut at = 0x46;
    while at + 6 <= fill.len() {
        if fill[at] == 0x1a {
            at += 2;
        }
        let Some(header) = fill.get(at..at + 6) else {
            break;
        };
        let length = usize::from(header[5]);
        if length < 2 {
            break;
        }
        let end = at + 4 + length;
        if header[4] == kind && length >= value.len() + 2 && end <= fill.len() {
            fill[end - value.len()..end].copy_from_slice(value);
            return Ok(());
        }
        at = end;
    }
    bail!("锐捷属性 0x{kind:02x} 不存在");
}

pub fn client_code(path: &Path) -> Result<Vec<u8>> {
    let data = fs::read(path)?;
    let bytes = |at: usize, n: usize| data.get(at..at + n).context("8021x.exe 的 PE 文件截断");
    let word = |at| -> Result<u16> { Ok(u16::from_le_bytes(bytes(at, 2)?.try_into()?)) };
    let dword = |at| -> Result<u32> { Ok(u32::from_le_bytes(bytes(at, 4)?.try_into()?)) };
    let pe = dword(0x3c)? as usize;
    if bytes(0, 2)? != b"MZ" || bytes(pe, 4)? != b"PE\0\0" {
        bail!("不是有效的 PE 文件");
    }
    let table = pe + 24 + usize::from(word(pe + 20)?);
    for i in 0..usize::from(word(pe + 6)?) {
        let at = table + i * 40;
        if dword(at + 36)? & 0x2000_0020 == 0x2000_0020 {
            return Ok(bytes(dword(at + 20)? as usize, dword(at + 16)? as usize)?.to_vec());
        }
    }
    bail!("8021x.exe 没有可执行代码段");
}

pub fn apply_check(fill: &mut [u8], seed: &[u8], code: &[u8]) -> Result<()> {
    if seed.len() < 16 {
        bail!("服务端校验种子不足 16 字节");
    }
    let mut table = Vec::with_capacity(144);
    let size = code.len() / 8;
    for i in 0..8 {
        let mut digest = md5::Context::new();
        digest.consume(seed);
        digest.consume(&code[i * size..(i + 1) * size]);
        table.push(seed[i * 2]);
        table.extend(digest.finalize().0);
        table.push(seed[i * 2 + 1]);
    }
    property(fill, 0x17, format!("{:X}", md5::compute(table)).as_bytes())
}

pub struct Frames {
    pub local: Mac,
    pub dest: Mac,
    pub mode: u8,
    pub fill: Vec<u8>,
}

impl Frames {
    fn prefix(&self, kind: u8, len: usize) -> Vec<u8> {
        let mut frame = vec![0; len];
        frame[..6].copy_from_slice(&self.dest);
        frame[6..12].copy_from_slice(&self.local);
        frame[12..16].copy_from_slice(&[0x88, 0x8e, 1, kind]);
        frame
    }

    pub fn control(&self, kind: u8) -> Vec<u8> {
        if self.mode == 2 {
            let mut frame = self.prefix(kind, 60);
            if kind == 1 {
                frame[..6].copy_from_slice(&STANDARD);
            }
            frame[18..].fill(0xa5);
            return frame;
        }
        let mut frame = self.prefix(kind, 1000);
        frame[18..18 + self.fill.len()].copy_from_slice(&self.fill);
        frame
    }

    pub fn identity(&self, request: &[u8], user: &[u8]) -> Vec<u8> {
        let cernet = self.mode == 2;
        let start = if cernet { 48 } else { 23 };
        let mut frame = self.response(request[19], 1, start + user.len(), cernet);
        if cernet {
            frame[23] = 1;
            for (out, input) in frame[24..36].iter_mut().zip(request.iter().skip(24)) {
                *out = *input;
            }
            frame[40..48].copy_from_slice(b"03.02.05");
        }
        frame[start..start + user.len()].copy_from_slice(user);
        if !cernet {
            let at = start + user.len();
            frame[at..at + self.fill.len()].copy_from_slice(&self.fill);
        }
        frame
    }

    pub fn challenge(
        &self,
        request: &[u8],
        user: &[u8],
        password: &[u8],
        code: &[u8],
    ) -> Result<Vec<u8>> {
        let seed = request
            .get(24..24 + usize::from(request[23]))
            .context("服务端 MD5 请求截断")?;
        let cernet = self.mode == 2;
        let mut digest = md5::Context::new();
        digest.consume([request[19]]);
        digest.consume(password);
        if cernet {
            digest.consume(b"xxghlmxhzb");
        }
        digest.consume(seed);
        let mut frame = self.response(request[19], 4, 40 + user.len(), cernet);
        frame[23] = 16;
        frame[24..40].copy_from_slice(&digest.finalize().0);
        let at = 40 + user.len();
        frame[40..at].copy_from_slice(user);
        if !cernet {
            let mut fill = self.fill.clone();
            if !code.is_empty() {
                apply_check(&mut fill, seed, code)?;
            }
            frame[at..at + fill.len()].copy_from_slice(&fill);
        }
        Ok(frame)
    }

    fn response(&self, id: u8, kind: u8, end: usize, cernet: bool) -> Vec<u8> {
        let mut frame = self.prefix(0, if cernet { end } else { 1000 });
        let length = ((end - 18) as u16).to_be_bytes();
        frame[16..18].copy_from_slice(&length);
        frame[18..20].copy_from_slice(&[2, id]);
        frame[20..22].copy_from_slice(&length);
        frame[22] = kind;
        frame
    }

    pub fn echo(&self, key: u32, sequence: u32) -> Vec<u8> {
        if self.mode == 2 {
            return self.control(6);
        }
        let mut frame = self.prefix(0xbf, 45);
        frame[16..].copy_from_slice(ECHO_TEMPLATE);
        frame[24..28].copy_from_slice(&key.wrapping_add(sequence).to_be_bytes().map(encode));
        frame[34..38].copy_from_slice(&sequence.to_be_bytes().map(encode));
        frame
    }
}

pub fn echo_key(packet: &[u8]) -> u32 {
    let offset = 0x1c + usize::from(*packet.get(0x1b).unwrap_or(&0)) + 0x69 + 24;
    packet
        .get(offset..offset + 4)
        .and_then(|key| <[u8; 4]>::try_from(key).ok())
        .map(|bytes| u32::from_be_bytes(bytes.map(encode)))
        .unwrap_or_default()
}

pub fn server_messages(packet: &[u8]) -> Vec<String> {
    let Some(&length) = packet.get(27) else {
        return vec![];
    };
    let end = 28 + usize::from(length);
    let second = end + 0x69 + 39;
    let second_len = packet
        .get(second - 1)
        .copied()
        .unwrap_or_default()
        .saturating_sub(2);
    [
        packet.get(28..end),
        packet.get(second..second + usize::from(second_len)),
    ]
    .into_iter()
    .flatten()
    .filter_map(|raw| {
        let (message, _, _) = encoding_rs::GBK.decode(raw);
        let message = message.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        (!message.is_empty()).then(|| message.to_owned())
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruijie_frames_match_legacy_client() -> Result<()> {
        let local = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let addresses = [
            [192, 168, 0, 2],
            [255, 255, 255, 0],
            [192, 168, 0, 1],
            [1, 1, 1, 1],
        ];
        let base = fill((5, 0), 2, addresses, local)?;
        let legacy = fill((0, 0), 0, addresses, local)?;
        assert_eq!(base.len(), 0x1d7);
        assert_eq!(legacy.len(), 0x80);
        assert_eq!(base[2..4], [0x37, 0x77]);
        let mut frames = Frames {
            local,
            dest: RUIJIE,
            mode: 1,
            fill: base,
        };
        let mut request = [0; 40];
        request[19] = 9;
        request[23] = 16;
        for (i, byte) in request[24..].iter_mut().enumerate() {
            *byte = (i + 1) as u8;
        }
        // An isolated synthetic PE code section keeps the test independent of vendor binaries.
        let expected_code: Vec<u8> = (0..8).flat_map(|index| [index, index]).collect();
        let mut pe = vec![0; 0xa0];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x40;
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x46] = 1;
        pe[0x68] = 16;
        pe[0x6c] = 0x90;
        pe[0x7c..0x80].copy_from_slice(&0x2000_0020u32.to_le_bytes());
        pe[0x90..].copy_from_slice(&expected_code);
        let reference = tempfile::NamedTempFile::new_in(env!("CARGO_MANIFEST_DIR"))?;
        fs::write(reference.path(), pe)?;
        let code = client_code(reference.path())?;
        assert_eq!(code, expected_code);
        let challenge = frames.challenge(&request, b"student", b"fake-password", &code)?;
        assert!(
            challenge
                .windows(32)
                .any(|bytes| bytes == b"F7E3A5F10E9E6EDD8CF5D1729CE2C66D")
        );
        assert_eq!(&challenge[16..24], &[0, 29, 2, 9, 0, 29, 4, 16]);
        assert_eq!(&frames.control(2)[12..18], &[0x88, 0x8e, 1, 2, 0, 0]);
        assert_eq!(frames.echo(0, 0x102b).len(), 45);
        frames.mode = 2;
        assert_eq!(&frames.control(1)[..6], &STANDARD);
        assert_eq!(
            frames
                .challenge(&request, b"student", b"fake-password", &code)?
                .len(),
            47
        );
        Ok(())
    }
}
