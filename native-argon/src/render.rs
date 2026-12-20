//! Named byte buffers derived from authenticated PNG artifacts.
use crate::{
    backend::{remaining, Output},
    check, Error, Result,
};
use image::{ImageFormat, ImageReader};
use rosetta_squint_hash as squint;
use std::{
    collections::HashSet,
    io::{Cursor, Read, Seek, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const NAMES: &[&str] = &[
    "render_phash",
    "render_dhash",
    "render_ahash",
    "render_chash",
    "render_ocr",
    "render_qr",
];

fn ocr(gray: &image::GrayImage, path: &Path, end: Instant) -> Result<Vec<u8>> {
    // Feed decoded pixels only. Anonymous files prevent pipe backpressure
    // from blocking the scanner while it enforces the job deadline.
    let io = |_| Error::Invalid;
    let mut input = tempfile::tempfile().map_err(io)?;
    write!(input, "P5\n{} {}\n255\n", gray.width(), gray.height()).map_err(io)?;
    input.write_all(gray.as_raw()).map_err(io)?;
    input.rewind().map_err(io)?;
    let mut output = tempfile::tempfile().map_err(io)?;
    remaining(end)?;
    let mut child = Command::new(path)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("OMP_THREAD_LIMIT", "1")
        .args(["stdin", "stdout", "-l", "eng", "--psm", "11"])
        .stdin(input)
        .stdout(output.try_clone().map_err(io)?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(io)?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                check(status.success())?;
                break;
            }
            Ok(None) if remaining(end).is_ok() => std::thread::sleep(Duration::from_millis(5)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(if result.is_err() {
                    Error::Invalid
                } else {
                    Error::Timeout
                });
            }
        }
    }
    output.rewind().map_err(io)?;
    let mut bytes = Vec::new();
    output.take(262145).read_to_end(&mut bytes).map_err(io)?;
    check(bytes.len() <= 262144)?;
    Ok(bytes)
}

pub fn analyze(
    data: &[u8],
    wanted: &HashSet<&str>,
    tesseract: Option<&Path>,
    pixels: &mut u64,
    end: Instant,
    out: &mut Output,
) -> Result<()> {
    remaining(end)?;
    let mut reader = ImageReader::with_format(Cursor::new(data), ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(96 << 20);
    reader.limits(limits);
    let (w, h) = ImageReader::with_format(Cursor::new(data), ImageFormat::Png)
        .into_dimensions()
        .map_err(|_| Error::Invalid)?;
    let area = u64::from(w) * u64::from(h);
    if area > 12_000_000 {
        return Err(Error::Limit);
    }
    *pixels = pixels.checked_sub(area).ok_or(Error::Limit)?;
    let img = reader.decode().map_err(|_| Error::Invalid)?;
    for name in NAMES.iter().copied().filter(|name| wanted.contains(name)) {
        remaining(end)?;
        let hash = match name {
            "render_phash" => squint::phash(&img, 8),
            "render_ahash" => squint::average_hash(&img, 8),
            "render_dhash" => squint::dhash(&img, 8),
            "render_chash" => squint::colorhash(&img, 4),
            _ => continue,
        }
        .map_err(|_| Error::Invalid)?;
        out.buffer(name, hash.to_string().into_bytes())?;
    }
    if wanted.contains("render_ocr") || wanted.contains("render_qr") {
        let gray = img.to_luma8();
        if wanted.contains("render_ocr") {
            let text = ocr(&gray, tesseract.ok_or(Error::Invalid)?, end)?;
            if !text.is_empty() {
                out.buffer("render_ocr", text)?;
            }
        }
        if wanted.contains("render_qr") {
            remaining(end)?;
            let mut prepared =
                rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
                    gray[(x as u32, y as u32)][0]
                });
            for grid in prepared.detect_grids() {
                remaining(end)?;
                let mut data = Vec::new();
                if grid.decode_to(&mut data).is_ok() && !data.is_empty() {
                    out.buffer("render_qr", data)?;
                }
            }
        }
    }
    remaining(end)?;
    Ok(())
}

// Argon's Hamming predicate accepts hexadecimal strings. Keep arbitrary
// QR payloads and OCR content byte-oriented and isolated by occurrence.
pub fn attach(doc: &mut argon_matrix::Document, name: &str, value: &[u8]) -> Result<()> {
    if matches!(
        name,
        "render_phash" | "render_dhash" | "render_ahash" | "render_chash"
    ) {
        let hex = std::str::from_utf8(value).map_err(|_| Error::Invalid)?;
        doc.push_json_buffer(name, &serde_json::Value::String(hex.to_owned()));
    } else {
        doc.push_bytes_buffer(name, value.to_vec());
    }
    Ok(())
}
