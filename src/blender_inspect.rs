//! Metadata only for Blender's classic, uncompressed 12-byte file header.
//! No file I/O, decompression, scene loading, code execution, or Blender dependency.
//! A recognizable header is NOT evidence that the following scene is valid or safe.

/// A classic uncompressed Blender header is exactly 12 bytes.
pub const CLASSIC_HEADER_BYTES: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendHeader {
    /// Width specified in the file, not the width of the current machine.
    pub pointer_bytes: u8,
    pub byte_order: ByteOrder,
    /// Three-digit file version code. This does not imply reader compatibility.
    pub version_code: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    Compressed,
    Truncated,
    BadSignature,
    UnknownPointerWidth,
    UnknownByteOrder,
    NonDecimalVersion,
}

/// Inspect at most the first 12 bytes. Does not interpret or retain a scene body.
pub fn inspect_classic_header(prefix: &[u8]) -> Result<BlendHeader, HeaderError> {
    if prefix.starts_with(&[0x1f, 0x8b]) || prefix.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(HeaderError::Compressed);
    }

    let h = prefix
        .get(..CLASSIC_HEADER_BYTES)
        .ok_or(HeaderError::Truncated)?;
    if &h[..7] != b"BLENDER" {
        return Err(HeaderError::BadSignature);
    }
    let pointer_bytes = match h[7] {
        b'_' => 4,
        b'-' => 8,
        _ => return Err(HeaderError::UnknownPointerWidth),
    };
    let byte_order = match h[8] {
        b'v' => ByteOrder::Little,
        b'V' => ByteOrder::Big,
        _ => return Err(HeaderError::UnknownByteOrder),
    };
    let mut version_code = 0u16;
    for &b in &h[9..12] {
        if !b.is_ascii_digit() {
            return Err(HeaderError::NonDecimalVersion);
        }
        version_code = version_code * 10 + u16::from(b - b'0');
    }
    Ok(BlendHeader {
        pointer_bytes,
        byte_order,
        version_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_pointer_and_byte_order_markers_are_independent() {
        for (marker, bytes) in [(b'_', 4), (b'-', 8)] {
            for (order, expected_order) in [(b'v', ByteOrder::Little), (b'V', ByteOrder::Big)] {
                let mut head = *b"BLENDER-v280";
                head[7] = marker;
                head[8] = order;
                assert_eq!(
                    inspect_classic_header(&head),
                    Ok(BlendHeader {
                        pointer_bytes: bytes,
                        byte_order: expected_order,
                        version_code: 280,
                    })
                );
            }
        }
    }

    #[test]
    fn rejects_every_short_classic_prefix() {
        let head = b"BLENDER-v300";
        for n in 0..head.len() {
            assert_eq!(
                inspect_classic_header(&head[..n]),
                Err(HeaderError::Truncated)
            );
        }
    }

    #[test]
    fn rejects_invalid_markers() {
        for (head, error) in [
            (b"BLENDEr-v300", HeaderError::BadSignature),
            (b"BLENDER?v300", HeaderError::UnknownPointerWidth),
            (b"BLENDER-?300", HeaderError::UnknownByteOrder),
            (b"BLENDER-vx00", HeaderError::NonDecimalVersion),
            (b"BLENDER-v3x0", HeaderError::NonDecimalVersion),
            (b"BLENDER-v30x", HeaderError::NonDecimalVersion),
        ] {
            assert_eq!(inspect_classic_header(head), Err(error));
        }
    }

    #[test]
    fn identifies_compressed_signatures_without_decoding() {
        assert_eq!(
            inspect_classic_header(&[0x1f, 0x8b]),
            Err(HeaderError::Compressed)
        );
        assert_eq!(
            inspect_classic_header(&[0x28, 0xb5, 0x2f, 0xfd]),
            Err(HeaderError::Compressed)
        );
    }

    #[test]
    fn body_is_neither_required_nor_inspected() {
        let head = b"BLENDER-v403";
        assert_eq!(inspect_classic_header(head).unwrap().version_code, 403);
        assert_eq!(
            inspect_classic_header(b"BLENDER-v403\0garbage"),
            inspect_classic_header(head)
        );
    }
}
