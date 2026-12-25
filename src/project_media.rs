//! Bounded metadata inspection for an already-authorized buffer. No filesystem, decoder, or I/O.
//! Image dimensions are the stored raster dimensions; they ignore display rotation. A valid
//! image header is not proof that the full image will decode. WAVE requires a complete RIFF
//! container and supports ordinary PCM and IEEE float, not compressed audio or RF64.

pub(crate) const MAX_MEDIA_BYTES: usize = 1024 * 1024;
const MAX_SEGMENTS: usize = 256;
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MediaMetadata {
    Image {
        format: &'static str,
        width: u32,
        height: u32,
    },
    Wave {
        encoding: &'static str,
        channels: u16,
        sample_rate_hz: u32,
        bits_per_sample: u16,
        sample_frames: u64,
        /// Whole milliseconds, rounded down.
        duration_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MediaError {
    TooLarge,
    Unsupported,
    Invalid,
    TooManySections,
}

impl std::fmt::Display for MediaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "Media metadata input exceeds the size limit.",
            Self::Unsupported => "Unsupported media format or encoding.",
            Self::Invalid => "Incomplete or inconsistent media header.",
            Self::TooManySections => "Media header exceeds the section limit.",
        })
    }
}

impl std::error::Error for MediaError {}

pub(crate) fn inspect(bytes: &[u8]) -> Result<MediaMetadata, MediaError> {
    if bytes.len() > MAX_MEDIA_BYTES {
        return Err(MediaError::TooLarge);
    }
    if bytes.starts_with(PNG_MAGIC) {
        return png(bytes);
    }
    if bytes.starts_with(&[0xff, 0xd8]) {
        return jpeg(bytes);
    }
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        return wave(bytes);
    }
    Err(MediaError::Unsupported)
}

fn field<const N: usize>(slice: &[u8], offset: usize) -> Result<[u8; N], MediaError> {
    slice
        .get(offset..)
        .and_then(|s| s.get(..N))
        .and_then(|s| s.try_into().ok())
        .ok_or(MediaError::Invalid)
}

// The header checksum covers only the 17 fixed bytes comprising "IHDR" and its data.
fn png_crc(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn png(bytes: &[u8]) -> Result<MediaMetadata, MediaError> {
    let h = bytes.get(..33).ok_or(MediaError::Invalid)?;
    if h[8..12] != 13u32.to_be_bytes()
        || &h[12..16] != b"IHDR"
        || png_crc(&h[12..29]) != u32::from_be_bytes(field(h, 29)?)
    {
        return Err(MediaError::Invalid);
    }
    let width = u32::from_be_bytes(field(h, 16)?);
    let height = u32::from_be_bytes(field(h, 20)?);
    let depth_ok = match h[25] {
        0 => matches!(h[24], 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(h[24], 8 | 16),
        3 => matches!(h[24], 1 | 2 | 4 | 8),
        _ => false,
    };
    if !(1..=0x7fff_ffff).contains(&width)
        || !(1..=0x7fff_ffff).contains(&height)
        || !depth_ok
        || h[26] != 0
        || h[27] != 0
        || h[28] > 1
    {
        return Err(MediaError::Invalid);
    }
    Ok(MediaMetadata::Image {
        format: "png",
        width,
        height,
    })
}

fn jpeg(bytes: &[u8]) -> Result<MediaMetadata, MediaError> {
    let mut tail = bytes.get(2..).ok_or(MediaError::Invalid)?;
    for _ in 0..MAX_SEGMENTS {
        if tail.first() != Some(&0xff) {
            return Err(MediaError::Invalid);
        }
        let fill = tail
            .iter()
            .position(|&b| b != 0xff)
            .ok_or(MediaError::Invalid)?;
        let marker = tail[fill];
        tail = &tail[fill + 1..];
        // Before a supported frame, no entropy data, restarts, extra SOI or EOI are expected.
        if matches!(marker, 0x00 | 0xd0..=0xda) {
            return Err(MediaError::Invalid);
        }
        if marker == 0x01 {
            continue;
        } // TEM has no length field.
        let len = usize::from(u16::from_be_bytes(field(tail, 0)?));
        if len < 2 {
            return Err(MediaError::Invalid);
        }
        let body = tail.get(2..len).ok_or(MediaError::Invalid)?;
        tail = &tail[len..];
        match marker {
            0xc0..=0xc2 => {
                let header = body.get(..6).ok_or(MediaError::Invalid)?;
                let height = u32::from(u16::from_be_bytes(field(header, 1)?));
                let width = u32::from(u16::from_be_bytes(field(header, 3)?));
                let components = usize::from(header[5]);
                if components == 0
                    || body.len() != 6 + 3 * components
                    || width == 0
                    || !matches!(header[0], 8 | 12)
                    || (marker == 0xc0 && header[0] != 8)
                {
                    return Err(MediaError::Invalid);
                }
                // DNL can defer the height until after entropy data; intentionally not decoded.
                if height == 0 {
                    return Err(MediaError::Unsupported);
                }
                return Ok(MediaMetadata::Image {
                    format: "jpeg",
                    width,
                    height,
                });
            }
            0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => return Err(MediaError::Unsupported),
            // Skip opaque table/APP/COM payloads by declared length; never extract their values.
            _ => {}
        }
    }
    Err(MediaError::TooManySections)
}

fn wave(bytes: &[u8]) -> Result<MediaMetadata, MediaError> {
    let declared =
        usize::try_from(u32::from_le_bytes(field(bytes, 4)?)).map_err(|_| MediaError::Invalid)?;
    let end = 8usize.checked_add(declared).ok_or(MediaError::Invalid)?;
    let mut tail = bytes.get(12..end).ok_or(MediaError::Invalid)?;
    let mut fmt: Option<[u8; 16]> = None;
    let mut data_length = None;
    let mut n = 0;
    while !tail.is_empty() {
        if n == MAX_SEGMENTS {
            return Err(MediaError::TooManySections);
        }
        n += 1;
        let kind = field::<4>(tail, 0)?;
        let len = usize::try_from(u32::from_le_bytes(field(tail, 4)?))
            .map_err(|_| MediaError::Invalid)?;
        let end = 8usize.checked_add(len).ok_or(MediaError::Invalid)?;
        let padded = end.checked_add(len % 2).ok_or(MediaError::Invalid)?;
        let body = tail.get(8..end).ok_or(MediaError::Invalid)?;
        tail = tail.get(padded..).ok_or(MediaError::Invalid)?;
        if &kind == b"fmt " {
            if fmt.is_some() {
                return Err(MediaError::Invalid);
            }
            fmt = Some(field(body, 0)?);
        } else if &kind == b"data" {
            if data_length.is_some() {
                return Err(MediaError::Invalid);
            }
            data_length = Some(len);
        }
    }
    let fmt = fmt.ok_or(MediaError::Invalid)?;
    let size = data_length.ok_or(MediaError::Invalid)? as u64;
    let code = u16::from_le_bytes(field(&fmt, 0)?);
    let channels = u16::from_le_bytes(field(&fmt, 2)?);
    let sample_rate_hz = u32::from_le_bytes(field(&fmt, 4)?);
    let byte_rate = u32::from_le_bytes(field(&fmt, 8)?);
    let align = u16::from_le_bytes(field(&fmt, 12)?);
    let bits_per_sample = u16::from_le_bytes(field(&fmt, 14)?);
    let encoding = match (code, bits_per_sample) {
        (1, 8 | 16 | 24 | 32) => "pcm",
        (3, 32 | 64) => "ieee_float",
        _ => return Err(MediaError::Unsupported),
    };
    let expected_align = u32::from(channels) * (u32::from(bits_per_sample) / 8);
    if channels == 0
        || sample_rate_hz == 0
        || align == 0
        || u32::from(align) != expected_align
        || u64::from(byte_rate) != u64::from(sample_rate_hz) * u64::from(align)
        || !size.is_multiple_of(u64::from(align))
    {
        return Err(MediaError::Invalid);
    }
    let sample_frames = size / u64::from(align);
    let duration_ms = sample_frames * 1_000 / u64::from(sample_rate_hz);
    Ok(MediaMetadata::Wave {
        encoding,
        channels,
        sample_rate_hz,
        bits_per_sample,
        sample_frames,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_header() -> Vec<u8> {
        // Known 1x1, RGBA8 IHDR including its standard checksum.
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89".to_vec()
    }
    fn jpeg_header() -> Vec<u8> {
        // APP1 is opaque. Repeated FF is a fill byte. SOF2 displays 640x480.
        vec![
            0xff, 0xd8, 0xff, 0xe1, 0, 6, 1, 2, 3, 4, 0xff, 0xff, 0xc2, 0, 11, 8, 1, 224, 2, 128,
            1, 1, 0x11, 0,
        ]
    }
    fn chunk(v: &mut Vec<u8>, name: &[u8; 4], payload: &[u8]) {
        v.extend(name);
        v.extend((payload.len() as u32).to_le_bytes());
        v.extend(payload);
        if !payload.len().is_multiple_of(2) {
            v.push(0);
        }
    }
    fn wave_fixture(code: u16, bits: u16, samples: usize) -> Vec<u8> {
        let mut v = b"RIFF\0\0\0\0WAVE".to_vec();
        let channels = 2u16;
        let align = channels * (bits / 8);
        let rate = 1000u32;
        let mut fmt = Vec::new();
        fmt.extend(code.to_le_bytes());
        fmt.extend(channels.to_le_bytes());
        fmt.extend(rate.to_le_bytes());
        fmt.extend((rate * u32::from(align)).to_le_bytes());
        fmt.extend(align.to_le_bytes());
        fmt.extend(bits.to_le_bytes());
        chunk(&mut v, b"JUNK", b"odd");
        chunk(&mut v, b"fmt ", &fmt);
        chunk(&mut v, b"data", &vec![0; samples * usize::from(align)]);
        let declared = (v.len() - 8) as u32;
        v[4..8].copy_from_slice(&declared.to_le_bytes());
        v
    }

    #[test]
    fn png_dimensions_only() {
        assert_eq!(
            inspect(&png_header()),
            Ok(MediaMetadata::Image {
                format: "png",
                width: 1,
                height: 1
            })
        );
        let mut bad = png_header();
        bad[32] ^= 1;
        assert_eq!(inspect(&bad), Err(MediaError::Invalid));
        let mut bad = png_header();
        bad[25] = 1;
        let crc = png_crc(&bad[12..29]);
        bad[29..33].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(inspect(&bad), Err(MediaError::Invalid));
    }
    #[test]
    fn jpeg_skips_app_and_reads_progressive_frame() {
        assert_eq!(
            inspect(&jpeg_header()),
            Ok(MediaMetadata::Image {
                format: "jpeg",
                width: 640,
                height: 480
            })
        );
        let mut bad = jpeg_header();
        bad[14] = 2;
        assert_eq!(inspect(&bad), Err(MediaError::Invalid));
        let mut deferred = jpeg_header();
        deferred[16..18].fill(0);
        assert_eq!(inspect(&deferred), Err(MediaError::Unsupported));
    }
    #[test]
    fn wav_pcm_stereo_duration_and_padding() {
        assert_eq!(
            inspect(&wave_fixture(1, 16, 250)),
            Ok(MediaMetadata::Wave {
                encoding: "pcm",
                channels: 2,
                sample_rate_hz: 1000,
                bits_per_sample: 16,
                sample_frames: 250,
                duration_ms: 250
            })
        );
    }
    #[test]
    fn wav_float_empty_and_unsupported() {
        assert!(matches!(
            inspect(&wave_fixture(3, 32, 0)),
            Ok(MediaMetadata::Wave {
                encoding: "ieee_float",
                sample_frames: 0,
                duration_ms: 0,
                ..
            })
        ));
        assert_eq!(
            inspect(&wave_fixture(7, 8, 2)),
            Err(MediaError::Unsupported)
        );
    }
    #[test]
    fn wav_rejects_inconsistent_fields_and_duplicate_chunks() {
        let mut bad = wave_fixture(1, 16, 2);
        let start = bad.windows(4).position(|s| s == b"fmt ").unwrap() + 8;
        bad[start + 12..start + 14].fill(0);
        assert_eq!(inspect(&bad), Err(MediaError::Invalid));
        let mut bad = wave_fixture(1, 16, 2);
        chunk(&mut bad, b"data", &[]);
        let size = (bad.len() - 8) as u32;
        bad[4..8].copy_from_slice(&size.to_le_bytes());
        assert_eq!(inspect(&bad), Err(MediaError::Invalid));
    }
    #[test]
    fn every_truncated_fixture_is_an_error() {
        for fixture in [png_header(), jpeg_header(), wave_fixture(1, 8, 7)] {
            for end in 0..fixture.len() {
                assert!(inspect(&fixture[..end]).is_err());
            }
        }
    }
    #[test]
    fn input_and_section_budgets() {
        assert_eq!(
            inspect(&vec![0; MAX_MEDIA_BYTES + 1]),
            Err(MediaError::TooLarge)
        );
        let mut many = vec![0xff, 0xd8];
        for _ in 0..MAX_SEGMENTS {
            many.extend([0xff, 0xe0, 0, 2]);
        }
        many.extend_from_slice(&jpeg_header()[2..]);
        assert_eq!(inspect(&many), Err(MediaError::TooManySections));
        assert_eq!(inspect(b"<svg></svg>"), Err(MediaError::Unsupported));
    }
}
