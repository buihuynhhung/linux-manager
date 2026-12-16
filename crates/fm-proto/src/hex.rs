//! Mã hóa hex nhỏ gọn, dùng cho token và fingerprint (không cần thêm crate).

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Mã hóa thành chuỗi hex chữ thường.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Giải mã chuỗi hex có đúng `N` byte (chấp nhận cả chữ hoa).
pub fn decode_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = raw.as_chunks::<2>();
    for (dst, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *dst = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(out)
}

/// Giải mã chuỗi hex độ dài bất kỳ (chẵn).
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = raw.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?))
        .collect()
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
