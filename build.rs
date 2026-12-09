use std::{env, fs, path::PathBuf};

const SIZES: [u8; 5] = [16, 24, 32, 48, 64];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let images: Vec<_> = SIZES
        .iter()
        .map(|&size| rasterize(usize::from(size)))
        .collect();
    fs::write(out.join("fucknet.rgba"), images.last().unwrap()).unwrap();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let path = out.join("fucknet.ico");
    fs::write(&path, icon_file(&images)).unwrap();
    let resource = out.join("fucknet.rc");
    let path = path.to_string_lossy().replace('\\', "/");
    fs::write(&resource, format!("101 ICON \"{path}\"\n")).unwrap();
    embed_resource::compile_for(resource, ["mhcore", "mhconfig"], embed_resource::NONE)
        .manifest_required()
        .expect("embed the FuckNet application icons");
}

fn rasterize(size: usize) -> Vec<u8> {
    let ink = [26, 47, 48];
    let mint = [129, 247, 200];
    let mut pixels = Vec::with_capacity(size * size * 4);
    for row in 0..size {
        for column in 0..size {
            let mut samples = [0u32; 4];
            for dy in 0..4 {
                for dx in 0..4 {
                    let x = ((column * 4 + dx) as f32 + 0.5) * 32.0 / (size * 4) as f32;
                    let y = ((row * 4 + dy) as f32 + 0.5) * 32.0 / (size * 4) as f32;
                    let corner_x = x - x.clamp(7.0, 25.0);
                    let corner_y = y - y.clamp(7.0, 25.0);
                    if corner_x * corner_x + corner_y * corner_y > 41.0 {
                        continue;
                    }

                    let stem = (8.0..12.5).contains(&x) && (8.0..24.0).contains(&y);
                    let top = (12.5..23.9).contains(&x) && (8.0..12.2).contains(&y) && x + y < 34.6;
                    let middle =
                        (12.5..20.4).contains(&x) && (14.4..18.6).contains(&y) && x + y < 37.6;
                    let terminal = (x - 23.0).powi(2) + (y - 22.4).powi(2) <= 5.1;
                    let color = if stem || top || middle || terminal {
                        mint
                    } else {
                        ink
                    };
                    for (sum, channel) in samples.iter_mut().zip(color) {
                        *sum += channel;
                    }
                    samples[3] += 1;
                }
            }
            let covered = samples[3];
            pixels.extend(samples[..3].iter().map(|sum| (sum / covered.max(1)) as u8));
            pixels.push((covered * 255 / 16) as u8);
        }
    }
    pixels
}

fn icon_file(images: &[Vec<u8>]) -> Vec<u8> {
    let mut directory = vec![0, 0, 1, 0, SIZES.len() as u8, 0];
    let mut entries = Vec::new();
    for (&size, image) in SIZES.iter().zip(images) {
        let width = usize::from(size);
        let mask_stride = width.div_ceil(32) * 4;
        let bitmap_len = 40 + image.len() + mask_stride * width;
        directory.extend([size, size, 0, 0, 1, 0, 32, 0]);
        directory.extend((bitmap_len as u32).to_le_bytes());
        let offset = 6 + SIZES.len() * 16 + entries.len();
        directory.extend((offset as u32).to_le_bytes());
        for value in [
            40u32,
            width as u32,
            width as u32 * 2,
            (32 << 16) | 1,
            0,
            0,
            0,
            0,
            0,
            0,
        ] {
            entries.extend(value.to_le_bytes());
        }
        for row in image.chunks_exact(width * 4).rev() {
            for pixel in row.as_chunks::<4>().0 {
                entries.extend([pixel[2], pixel[1], pixel[0], pixel[3]]);
            }
        }
        for row in image.chunks_exact(width * 4).rev() {
            let mut mask = vec![0; mask_stride];
            for (x, pixel) in row.as_chunks::<4>().0.iter().enumerate() {
                if pixel[3] == 0 {
                    mask[x / 8] |= 0x80 >> (x % 8);
                }
            }
            entries.extend(mask);
        }
    }
    directory.extend(entries);
    directory
}
