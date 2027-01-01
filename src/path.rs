//! Zero-decode header-hopping path navigation and scalar extraction.
//!
//! Numeric dot-paths (for example `'9.3'`) execute on a zero-allocation fast path without
//! parsing Field #0. Named segments (for example `'location.city'`) lazily resolve Field #0
//! `SchemaMeta` (including root-declared `children` overlays and local nested Field #0 blocks).

use std::borrow::Cow;

use omnibuf_core::wire::{
    decode_varint, decode_zigzag, read_len_slice, read_str_slice, read_tag_at, skip_value_opt,
    MAX_FIELD_NUMBER, WIRE_ARRAY, WIRE_BOOL_FALSE, WIRE_BOOL_TRUE, WIRE_BYTES, WIRE_EXTENDED,
    WIRE_FIXED32, WIRE_FIXED64, WIRE_FLOAT32, WIRE_FLOAT64, WIRE_MAP, WIRE_SFIXED32, WIRE_SFIXED64,
    WIRE_SINT, WIRE_STRING, WIRE_SUB_MSG, WIRE_UINT,
};
use omnibuf_core::{
    decode_blind_with_options, encode_base64, merge_schema_meta, read_field0_schema_meta,
    stringify_blind_json, validate_field0, DecodeBlindOptions, SchemaMeta,
};

/// Canonical OmniBuf v1 wire type name returned by `omnibuf_wire_type` and `omnibuf_each`.
#[inline]
pub fn wire_type_name(wt: u8) -> Option<&'static str> {
    match wt {
        WIRE_UINT => Some("uint"),
        WIRE_SINT => Some("sint"),
        WIRE_BOOL_FALSE | WIRE_BOOL_TRUE => Some("bool"),
        WIRE_FIXED32 => Some("fixed32"),
        WIRE_FIXED64 => Some("fixed64"),
        WIRE_SFIXED32 => Some("sfixed32"),
        WIRE_SFIXED64 => Some("sfixed64"),
        WIRE_FLOAT32 => Some("float32"),
        WIRE_FLOAT64 => Some("float64"),
        WIRE_STRING => Some("string"),
        WIRE_BYTES => Some("bytes"),
        WIRE_SUB_MSG => Some("submsg"),
        WIRE_ARRAY => Some("array"),
        WIRE_MAP => Some("map"),
        WIRE_EXTENDED => Some("extended"),
        _ => None,
    }
}

/// Inline SIMD/word byte-slice equality avoiding dynamic `bcmp`/`memcmp` call overhead
/// on short paths (3-32 bytes) and medium Field #0 blocks (64-1024 bytes).
#[inline(always)]
pub(crate) fn bytes_eq_fast(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }
    let mut pa = a.as_ptr();
    let mut pb = b.as_ptr();
    let mut rem = len;
    // SAFETY: Every pointer offset stays strictly within `0..len` of both `a` and `b`.
    unsafe {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if rem >= 64 {
            use core::arch::aarch64::{
                veorq_u8, vld1q_u8, vmaxvq_u32, vorrq_u8, vreinterpretq_u32_u8,
            };
            let mut acc = veorq_u8(vld1q_u8(pa), vld1q_u8(pb));
            acc = vorrq_u8(acc, veorq_u8(vld1q_u8(pa.add(16)), vld1q_u8(pb.add(16))));
            acc = vorrq_u8(acc, veorq_u8(vld1q_u8(pa.add(32)), vld1q_u8(pb.add(32))));
            acc = vorrq_u8(acc, veorq_u8(vld1q_u8(pa.add(48)), vld1q_u8(pb.add(48))));
            pa = pa.add(64);
            pb = pb.add(64);
            rem -= 64;
            while rem >= 64 {
                let d0 = veorq_u8(vld1q_u8(pa), vld1q_u8(pb));
                let d1 = veorq_u8(vld1q_u8(pa.add(16)), vld1q_u8(pb.add(16)));
                let d2 = veorq_u8(vld1q_u8(pa.add(32)), vld1q_u8(pb.add(32)));
                let d3 = veorq_u8(vld1q_u8(pa.add(48)), vld1q_u8(pb.add(48)));
                acc = vorrq_u8(acc, vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3)));
                pa = pa.add(64);
                pb = pb.add(64);
                rem -= 64;
            }
            if rem > 0 {
                // Overlapping final 64-byte tail (safe since `len >= 64`).
                let ta = a.as_ptr().add(len - 64);
                let tb = b.as_ptr().add(len - 64);
                let d0 = veorq_u8(vld1q_u8(ta), vld1q_u8(tb));
                let d1 = veorq_u8(vld1q_u8(ta.add(16)), vld1q_u8(tb.add(16)));
                let d2 = veorq_u8(vld1q_u8(ta.add(32)), vld1q_u8(tb.add(32)));
                let d3 = veorq_u8(vld1q_u8(ta.add(48)), vld1q_u8(tb.add(48)));
                acc = vorrq_u8(acc, vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3)));
            }
            return vmaxvq_u32(vreinterpretq_u32_u8(acc)) == 0;
        }

        if rem <= 16 {
            if rem >= 8 {
                let a0 = core::ptr::read_unaligned(pa.cast::<u64>());
                let b0 = core::ptr::read_unaligned(pb.cast::<u64>());
                let a1 = core::ptr::read_unaligned(pa.add(rem - 8).cast::<u64>());
                let b1 = core::ptr::read_unaligned(pb.add(rem - 8).cast::<u64>());
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            if rem >= 4 {
                let a0 = core::ptr::read_unaligned(pa.cast::<u32>());
                let b0 = core::ptr::read_unaligned(pb.cast::<u32>());
                let a1 = core::ptr::read_unaligned(pa.add(rem - 4).cast::<u32>());
                let b1 = core::ptr::read_unaligned(pb.add(rem - 4).cast::<u32>());
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            if rem > 0 {
                let d0 = *pa ^ *pb;
                let dm = *pa.add(rem >> 1) ^ *pb.add(rem >> 1);
                let d1 = *pa.add(rem - 1) ^ *pb.add(rem - 1);
                return (d0 | dm | d1) == 0;
            }
            return true;
        }
        while rem >= 32 {
            let a0 = core::ptr::read_unaligned(pa.cast::<u128>());
            let b0 = core::ptr::read_unaligned(pb.cast::<u128>());
            let a1 = core::ptr::read_unaligned(pa.add(16).cast::<u128>());
            let b1 = core::ptr::read_unaligned(pb.add(16).cast::<u128>());
            if ((a0 ^ b0) | (a1 ^ b1)) != 0 {
                return false;
            }
            pa = pa.add(32);
            pb = pb.add(32);
            rem -= 32;
        }
        if rem >= 16 {
            let a0 = core::ptr::read_unaligned(pa.cast::<u128>());
            let b0 = core::ptr::read_unaligned(pb.cast::<u128>());
            if a0 != b0 {
                return false;
            }
            rem -= 16;
        }
        if rem > 0 {
            let a_tail = core::ptr::read_unaligned(a.as_ptr().add(len - 16).cast::<u128>());
            let b_tail = core::ptr::read_unaligned(b.as_ptr().add(len - 16).cast::<u128>());
            return a_tail == b_tail;
        }
        true
    }
}

#[inline]
fn parse_numeric_segment_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 9 {
        return None;
    }
    let mut n: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + u64::from(b - b'0');
    }
    if n == 0 || n > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&n) {
        return None;
    }
    Some(n as u32)
}

#[inline]
fn parse_numeric_segment(seg: &str) -> Option<u32> {
    parse_numeric_segment_bytes(seg.as_bytes())
}

/// Fast single-pass parser for purely numeric dot-separated paths (e.g. `b"9.3"`).
/// Returns `Some(count)` with parsed field numbers written into `out[..count]`,
/// or `None` if any segment is non-numeric, invalid, or exceeds `out.len()`.
#[inline]
pub(crate) fn parse_numeric_dot_path_bytes<const N: usize>(
    bytes: &[u8],
    out: &mut [u32; N],
) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut count = 0usize;
    let mut n: u64 = 0;
    let mut digits = 0usize;

    for &b in bytes {
        if b == b'.' {
            if digits == 0 || n == 0 || n > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&n) {
                return None;
            }
            if count >= N {
                return None;
            }
            out[count] = n as u32;
            count += 1;
            n = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            digits += 1;
            if digits > 9 {
                return None;
            }
            n = n * 10 + u64::from(b - b'0');
        } else {
            return None;
        }
    }

    if digits == 0 || n == 0 || n > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&n) {
        return None;
    }
    if count >= N {
        return None;
    }
    out[count] = n as u32;
    Some(count + 1)
}

#[inline]
fn parse_numeric_dot_path<const N: usize>(path: &str, out: &mut [u32; N]) -> Option<usize> {
    parse_numeric_dot_path_bytes(path.as_bytes(), out)
}

#[inline]
fn parse_field_prefix_segment_bytes(seg: &[u8]) -> Option<u32> {
    let rest = seg.strip_prefix(b"field_")?;
    if rest.is_empty() || rest[0] == b'0' {
        return None;
    }
    parse_numeric_segment_bytes(rest)
}

#[inline]
fn parse_field_prefix_segment(seg: &str) -> Option<u32> {
    parse_field_prefix_segment_bytes(seg.as_bytes())
}

/// Reason why the zero-allocation fast wire-walker requested fallback to the general resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WalkBail {
    /// Truncated or invalid wire encoding.
    Malformed,
    /// Encountered an additional Field #0 block after offset 0 (or inside a nested sub-message).
    ExtraField0,
    /// Target intermediate `WireSubMsg` appeared more than once and requires concatenation.
    MergedSubMsg,
}

/// Located leaf field returned by [`walk_and_locate_trusted`] / [`walk_and_locate_untrusted`].
#[derive(Clone, Copy)]
pub(crate) struct LocatedField<'a> {
    /// For length-prefixed types (`>= WIRE_STRING`), the payload bytes with length prefix stripped.
    /// For scalar/fixed types, the raw field value bytes.
    pub payload: &'a [u8],
    /// Byte offset of the field's value start (including length prefix) inside `container`.
    pub raw_val_pos: usize,
    /// 4-bit OmniBuf wire type.
    pub wire_type: u8,
    /// Containing message or sub-message slice.
    pub container: &'a [u8],
}

#[cold]
#[inline(never)]
fn read_tag_slow(packet: &[u8], pos: usize) -> Option<(u32, u8, usize)> {
    read_tag_at(packet, pos)
}

#[cold]
#[inline(never)]
fn read_large_len_trusted(packet: &[u8], pos: usize) -> Option<(usize, usize)> {
    let (b_len, bn) = decode_varint(packet.get(pos..)?)?;
    let len = usize::try_from(b_len).ok()?;
    let body_start = pos.checked_add(bn)?;
    let end = body_start.checked_add(len)?;
    (end <= packet.len()).then_some((body_start, end))
}

/// Reads a leading Field #0 (`tag = (0 << 4) | WIRE_SUB_MSG`) at offset 0 of `packet`.
/// Returns `Some((f0_body, f0_val_pos, after_f0))` if `packet` begins with Field #0.
#[inline(always)]
pub(crate) fn read_leading_field0(packet: &[u8]) -> Option<(&[u8], usize, usize)> {
    let n = packet.len();
    if n < 2 {
        return None;
    }
    // Canonical 1-byte Prefix-Varint for `(0 << 4) | 12`: `((12 << 1) | 1) = 0x19`.
    let b0 = unsafe { *packet.get_unchecked(0) };
    let val_pos = if b0 == 0x19 {
        1usize
    } else if (b0 & 1) == 0 {
        let (fnum, wt, next_pos) = read_tag_slow(packet, 0)?;
        if fnum != 0 || wt != WIRE_SUB_MSG {
            return None;
        }
        next_pos
    } else {
        return None;
    };

    if val_pos >= n {
        return None;
    }
    let lb = unsafe { *packet.get_unchecked(val_pos) };
    let (body_start, end) = if (lb & 2) != 0 {
        // Canonical 2-byte container length header (most common for Field #0!).
        if val_pos + 2 > n {
            return None;
        }
        let lo = lb as u16;
        let hi = unsafe { *packet.get_unchecked(val_pos + 1) } as u16;
        let bs = val_pos + 2;
        (bs, bs + usize::from(((hi << 8) | lo) >> 2))
    } else if (lb & 1) != 0 {
        let bs = val_pos + 1;
        (bs, bs + usize::from(lb >> 1))
    } else {
        read_large_len_trusted(packet, val_pos)?
    };
    if end > n {
        return None;
    }
    Some((&packet[body_start..end], val_pos, end))
}

/// Resolves a dot-separated `path` purely from a root Field #0 `SchemaMeta` body (`f0_body`),
/// writing resolved numeric field IDs into `out[..depth]`.
/// Returns `None` if any segment cannot be resolved from `f0_body` (so caller falls back to the
/// general resolver in case a local nested Field #0 defines that segment).
pub(crate) fn resolve_segments_from_field0<const N: usize>(
    f0_body: &[u8],
    path: &[u8],
    out: &mut [u32; N],
) -> Option<usize> {
    if path.is_empty() {
        return None;
    }
    let mut active_meta: Option<&[u8]> = Some(f0_body);
    let mut depth = 0usize;
    let mut iter = path.split(|&b| b == b'.').peekable();

    while let Some(seg) = iter.next() {
        if seg.is_empty() || depth >= N {
            return None;
        }
        let fnum = if let Some(n) = parse_numeric_segment_bytes(seg) {
            n
        } else if let Some(n) = active_meta.and_then(|m| scan_schema_meta_name(m, seg)) {
            n
        } else {
            parse_field_prefix_segment_bytes(seg)?
        };
        out[depth] = fnum;
        depth += 1;
        if iter.peek().is_some() {
            active_meta = active_meta.and_then(|m| scan_schema_meta_child(m, fnum));
        }
    }
    (depth > 0).then_some(depth)
}

/// Resolves a dot-separated `path` purely from a parsed `SchemaMeta`, writing resolved numeric
/// field IDs into `out[..depth]`. Returns `None` if any segment cannot be resolved from `meta`.
pub(crate) fn resolve_segments_from_schema_meta<const N: usize>(
    meta: &SchemaMeta,
    path: &[u8],
    out: &mut [u32; N],
) -> Option<usize> {
    let path_str = core::str::from_utf8(path).ok()?;
    if path_str.is_empty() {
        return None;
    }
    let mut active_meta: Option<&SchemaMeta> = Some(meta);
    let mut depth = 0usize;
    let mut iter = path_str.split('.').peekable();

    while let Some(seg) = iter.next() {
        if seg.is_empty() || depth >= N {
            return None;
        }
        let fnum = resolve_segment_num(seg, active_meta)?;
        out[depth] = fnum;
        depth += 1;
        if iter.peek().is_some() {
            active_meta = active_meta.and_then(|m| m.children.get(&fnum));
        }
    }
    (depth > 0).then_some(depth)
}

/// Scans `packet[pos..]` for a single (non-repeated) `WireSubMsg` with `target` field number.
/// Pre-validated (`trusted`) fast path: skips all non-target fields with register-only width math
/// and zero container-header re-validation.
#[inline(always)]
fn read_sub_msg_trusted_single<const BAIL_ON_F0: bool>(
    packet: &[u8],
    mut pos: usize,
    target: u32,
) -> Result<Option<&[u8]>, WalkBail> {
    let base = packet.as_ptr();
    let n = packet.len();
    let mut found_start = 0usize;
    let mut found_end = 0usize;
    let mut hits = 0u32;

    while pos < n {
        // SAFETY: `pos < n`.
        let b0 = unsafe { *base.add(pos) };
        let (fnum, wt, next_pos) = if (b0 & 1) != 0 {
            (u32::from(b0 >> 5), (b0 >> 1) & 0x0F, pos + 1)
        } else if (b0 & 2) != 0 {
            if pos + 2 > n {
                return Err(WalkBail::Malformed);
            }
            // SAFETY: `pos + 2 <= n`.
            let u = u16::from_le(unsafe { core::ptr::read_unaligned(base.add(pos).cast::<u16>()) })
                >> 2;
            (u32::from(u >> 4), (u & 0x0F) as u8, pos + 2)
        } else {
            match read_tag_slow(packet, pos) {
                Some(t) => t,
                None => return Err(WalkBail::Malformed),
            }
        };
        pos = next_pos;

        if BAIL_ON_F0 && fnum == 0 {
            return Err(WalkBail::ExtraField0);
        }

        if wt >= WIRE_STRING {
            if pos >= n {
                return Err(WalkBail::Malformed);
            }
            // SAFETY: `pos < n`.
            let lb = unsafe { *base.add(pos) };
            let (body_start, end) = if (lb & 1) != 0 {
                let bs = pos + 1;
                (bs, bs + usize::from(lb >> 1))
            } else if (lb & 2) != 0 {
                if pos + 2 > n {
                    return Err(WalkBail::Malformed);
                }
                // SAFETY: `pos + 2 <= n`.
                let len = usize::from(
                    u16::from_le(unsafe { core::ptr::read_unaligned(base.add(pos).cast::<u16>()) })
                        >> 2,
                );
                let bs = pos + 2;
                (bs, bs + len)
            } else {
                match read_large_len_trusted(packet, pos) {
                    Some(pair) => pair,
                    None => return Err(WalkBail::Malformed),
                }
            };
            if end > n {
                return Err(WalkBail::Malformed);
            }
            if fnum == target && wt == WIRE_SUB_MSG {
                hits += 1;
                if hits > 1 {
                    return Err(WalkBail::MergedSubMsg);
                }
                found_start = body_start;
                found_end = end;
            }
            pos = end;
        } else if wt >= WIRE_BOOL_FALSE {
            // wt 2,3 => 0 bytes; wt 4,6,8 => 4 bytes; wt 5,7,9 => 8 bytes.
            let skip = if wt < WIRE_FIXED32 {
                0usize
            } else {
                4usize << (wt & 1)
            };
            let end = pos + skip;
            if end > n {
                return Err(WalkBail::Malformed);
            }
            pos = end;
        } else {
            if pos >= n {
                return Err(WalkBail::Malformed);
            }
            // SAFETY: `pos < n`. Bit-packed nibble table `[9, 1, 2, 1, 4, 1, 2, 1]`.
            let vb = unsafe { *base.add(pos) };
            let skip = ((0x1214_1219u32 >> ((vb & 7) << 2)) & 0x0F) as usize;
            let end = pos + skip;
            if end > n {
                return Err(WalkBail::Malformed);
            }
            pos = end;
        }
    }

    if hits == 1 {
        // SAFETY: `found_start <= found_end <= n` verified when recorded.
        Ok(Some(unsafe {
            packet.get_unchecked(found_start..found_end)
        }))
    } else {
        Ok(None)
    }
}

/// Scans `packet[pos..]` for the last occurrence of `target`, returning its value slice and wire
/// type in a single zero-allocation pass. For length-prefixed types (`>= WIRE_STRING`), the
/// returned `payload` already has its length prefix stripped.
#[inline(always)]
fn locate_field_trusted<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    mut pos: usize,
    target: u32,
) -> Result<Option<LocatedField<'a>>, WalkBail> {
    let base = packet.as_ptr();
    let n = packet.len();
    let mut found = false;
    let mut found_payload_start = 0usize;
    let mut found_raw_pos = 0usize;
    let mut found_end = 0usize;
    let mut found_wt = 0u8;

    while pos < n {
        // SAFETY: `pos < n`.
        let b0 = unsafe { *base.add(pos) };
        let (fnum, wt, next_pos) = if (b0 & 1) != 0 {
            (u32::from(b0 >> 5), (b0 >> 1) & 0x0F, pos + 1)
        } else if (b0 & 2) != 0 {
            if pos + 2 > n {
                return Err(WalkBail::Malformed);
            }
            // SAFETY: `pos + 2 <= n`.
            let u = u16::from_le(unsafe { core::ptr::read_unaligned(base.add(pos).cast::<u16>()) })
                >> 2;
            (u32::from(u >> 4), (u & 0x0F) as u8, pos + 2)
        } else {
            match read_tag_slow(packet, pos) {
                Some(t) => t,
                None => return Err(WalkBail::Malformed),
            }
        };
        pos = next_pos;

        if BAIL_ON_F0 && fnum == 0 {
            return Err(WalkBail::ExtraField0);
        }

        if wt >= WIRE_STRING {
            if pos >= n {
                return Err(WalkBail::Malformed);
            }
            // SAFETY: `pos < n`.
            let lb = unsafe { *base.add(pos) };
            let (body_start, end) = if (lb & 1) != 0 {
                let bs = pos + 1;
                (bs, bs + usize::from(lb >> 1))
            } else if (lb & 2) != 0 {
                if pos + 2 > n {
                    return Err(WalkBail::Malformed);
                }
                // SAFETY: `pos + 2 <= n`.
                let len = usize::from(
                    u16::from_le(unsafe { core::ptr::read_unaligned(base.add(pos).cast::<u16>()) })
                        >> 2,
                );
                let bs = pos + 2;
                (bs, bs + len)
            } else {
                match read_large_len_trusted(packet, pos) {
                    Some(pair) => pair,
                    None => return Err(WalkBail::Malformed),
                }
            };
            if end > n {
                return Err(WalkBail::Malformed);
            }
            if fnum == target {
                found = true;
                found_payload_start = body_start;
                found_raw_pos = pos;
                found_end = end;
                found_wt = wt;
            }
            pos = end;
        } else if wt >= WIRE_BOOL_FALSE {
            let skip = if wt < WIRE_FIXED32 {
                0usize
            } else {
                4usize << (wt & 1)
            };
            let end = pos + skip;
            if end > n {
                return Err(WalkBail::Malformed);
            }
            if fnum == target {
                found = true;
                found_payload_start = pos;
                found_raw_pos = pos;
                found_end = end;
                found_wt = wt;
            }
            pos = end;
        } else {
            if pos >= n {
                return Err(WalkBail::Malformed);
            }
            // SAFETY: `pos < n`. Bit-packed nibble table `[9, 1, 2, 1, 4, 1, 2, 1]`.
            let vb = unsafe { *base.add(pos) };
            let skip = ((0x1214_1219u32 >> ((vb & 7) << 2)) & 0x0F) as usize;
            let end = pos + skip;
            if end > n {
                return Err(WalkBail::Malformed);
            }
            if fnum == target {
                found = true;
                found_payload_start = pos;
                found_raw_pos = pos;
                found_end = end;
                found_wt = wt;
            }
            pos = end;
        }
    }

    if found {
        // SAFETY: `found_payload_start <= found_end <= n` verified when recorded.
        Ok(Some(LocatedField {
            payload: unsafe { packet.get_unchecked(found_payload_start..found_end) },
            raw_val_pos: found_raw_pos,
            wire_type: found_wt,
            container: packet,
        }))
    } else {
        Ok(None)
    }
}

/// Walks a resolved numeric path `nums` on a pre-validated (`trusted`) OmniBuf packet starting
/// at `start_pos`, returning the final [`LocatedField`] with zero heap allocations.
#[inline(always)]
pub(crate) fn walk_and_locate_trusted<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    start_pos: usize,
    nums: &[u32],
) -> Result<Option<LocatedField<'a>>, WalkBail> {
    let Some((&last, parents)) = nums.split_last() else {
        return Ok(None);
    };
    let mut cur = packet;
    let mut cur_start = start_pos;
    for &fnum in parents {
        let Some(sub) = read_sub_msg_trusted_single::<BAIL_ON_F0>(cur, cur_start, fnum)? else {
            return Ok(None);
        };
        cur = sub;
        cur_start = 0;
    }
    locate_field_trusted::<BAIL_ON_F0>(cur, cur_start, last)
}

/// Walks a resolved numeric path `nums` on a pre-validated (`trusted`) OmniBuf packet and
/// returns the target `WireSubMsg` body slice directly (zero heap allocations on single match).
#[inline(always)]
pub(crate) fn walk_to_submsg_trusted<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    start_pos: usize,
    nums: &[u32],
) -> Result<Option<&'a [u8]>, WalkBail> {
    if nums.is_empty() {
        return Ok(None);
    }
    let mut cur = packet;
    let mut cur_start = start_pos;
    for &fnum in nums {
        let Some(sub) = read_sub_msg_trusted_single::<BAIL_ON_F0>(cur, cur_start, fnum)? else {
            return Ok(None);
        };
        cur = sub;
        cur_start = 0;
    }
    Ok(Some(cur))
}

/// Strictly-validated (`untrusted`, e.g. raw `bytea`) single-submessage scanner.
#[inline]
fn read_sub_msg_untrusted_single<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    mut pos: usize,
    target: u32,
) -> Result<Option<&'a [u8]>, WalkBail> {
    let n = packet.len();
    let mut first: Option<&'a [u8]> = None;

    while pos < n {
        let Some((fnum, wt, next_pos)) = read_tag_at(packet, pos) else {
            return Err(WalkBail::Malformed);
        };
        pos = next_pos;
        if fnum == 0 {
            if BAIL_ON_F0 {
                return Err(WalkBail::ExtraField0);
            }
            if wt != WIRE_SUB_MSG {
                return Err(WalkBail::Malformed);
            }
            pos = validate_field0(packet, pos, 0).map_err(|_| WalkBail::Malformed)?;
            continue;
        }
        if fnum == target && wt == WIRE_SUB_MSG {
            let (body, end) = read_len_slice(packet, pos, 0).map_err(|_| WalkBail::Malformed)?;
            if first.is_some() {
                return Err(WalkBail::MergedSubMsg);
            }
            first = Some(body);
            pos = end;
            continue;
        }
        pos = skip_value_opt(packet, pos, wt).ok_or(WalkBail::Malformed)?;
    }

    Ok(first)
}

/// Strictly-validated (`untrusted`, e.g. raw `bytea`) leaf field locator.
#[inline]
fn locate_field_untrusted<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    mut pos: usize,
    target: u32,
) -> Result<Option<LocatedField<'a>>, WalkBail> {
    let n = packet.len();
    let mut found: Option<(usize, usize, u8)> = None;

    while pos < n {
        let Some((fnum, wt, next_pos)) = read_tag_at(packet, pos) else {
            return Err(WalkBail::Malformed);
        };
        pos = next_pos;
        if fnum == 0 {
            if BAIL_ON_F0 {
                return Err(WalkBail::ExtraField0);
            }
            if wt != WIRE_SUB_MSG {
                return Err(WalkBail::Malformed);
            }
            pos = validate_field0(packet, pos, 0).map_err(|_| WalkBail::Malformed)?;
            continue;
        }
        let end = skip_value_opt(packet, pos, wt).ok_or(WalkBail::Malformed)?;
        if fnum == target {
            found = Some((pos, end, wt));
        }
        pos = end;
    }

    match found {
        None => Ok(None),
        Some((raw_pos, end, wt)) => {
            let payload = if wt >= WIRE_STRING {
                let (body, _) =
                    read_len_slice(packet, raw_pos, 0).map_err(|_| WalkBail::Malformed)?;
                body
            } else {
                &packet[raw_pos..end]
            };
            Ok(Some(LocatedField {
                payload,
                raw_val_pos: raw_pos,
                wire_type: wt,
                container: packet,
            }))
        }
    }
}

/// Walks a resolved numeric path `nums` on an untrusted (`bytea`) packet starting at `start_pos`.
#[inline]
pub(crate) fn walk_and_locate_untrusted<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    start_pos: usize,
    nums: &[u32],
) -> Result<Option<LocatedField<'a>>, WalkBail> {
    let Some((&last, parents)) = nums.split_last() else {
        return Ok(None);
    };
    let mut cur = packet;
    let mut cur_start = start_pos;
    for &fnum in parents {
        let Some(sub) = read_sub_msg_untrusted_single::<BAIL_ON_F0>(cur, cur_start, fnum)? else {
            return Ok(None);
        };
        cur = sub;
        cur_start = 0;
    }
    locate_field_untrusted::<BAIL_ON_F0>(cur, cur_start, last)
}

/// Walks a resolved numeric path `nums` on an untrusted (`bytea`) packet to a `WireSubMsg`.
#[inline]
pub(crate) fn walk_to_submsg_untrusted<'a, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    start_pos: usize,
    nums: &[u32],
) -> Result<Option<&'a [u8]>, WalkBail> {
    if nums.is_empty() {
        return Ok(None);
    }
    let mut cur = packet;
    let mut cur_start = start_pos;
    for &fnum in nums {
        let Some(sub) = read_sub_msg_untrusted_single::<BAIL_ON_F0>(cur, cur_start, fnum)? else {
            return Ok(None);
        };
        cur = sub;
        cur_start = 0;
    }
    Ok(Some(cur))
}

/// Formats `u64` into a stack buffer with zero heap allocation, returning the written ASCII slice.
#[inline]
pub(crate) fn format_u64_stack(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = 20usize;
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[i..]
}

/// Formats `i64` into a stack buffer with zero heap allocation, returning the written ASCII slice.
#[inline]
pub(crate) fn format_i64_stack(v: i64, buf: &mut [u8; 21]) -> &[u8] {
    let neg = v < 0;
    let mut u = v.unsigned_abs();
    let mut i = 21usize;
    loop {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

/// Scans `packet` using O(1) header hopping for the last occurrence of `target_field` (supporting
/// all 29-bit field numbers). Returns `(payload_slice_from_value_start, wire_type)`.
///
/// When `trusted` is `true` (native `omnibuf` columns already validated by `omnibuf_in`),
/// Field #0 blocks and containers are skipped in O(1) via their length prefix without
/// re-validating inner headers.
#[inline]
pub fn locate_field_u32_ex(packet: &[u8], target_field: u32, trusted: bool) -> Option<(&[u8], u8)> {
    if trusted {
        let loc = locate_field_trusted::<false>(packet, 0, target_field).ok()??;
        return Some((&packet[loc.raw_val_pos..], loc.wire_type));
    }
    let mut pos = 0;
    let n = packet.len();
    let mut found: Option<(&[u8], u8)> = None;

    while pos < n {
        let (fnum, wt, next_pos) = read_tag_at(packet, pos)?;
        pos = next_pos;
        if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return None;
            }
            pos = validate_field0(packet, pos, 0).ok()?;
            continue;
        }
        if fnum == target_field {
            found = Some((&packet[pos..], wt));
        }
        pos = skip_value_opt(packet, pos, wt)?;
    }
    found
}

/// Reads a `WireSubMsg` field for any 29-bit `target_field`, borrowing zero-copy when present
/// once or concatenating merged segments when repeated.
#[inline]
pub fn read_sub_msg_u32_ex(
    packet: &[u8],
    target_field: u32,
    trusted: bool,
) -> Option<Cow<'_, [u8]>> {
    if trusted {
        match read_sub_msg_trusted_single::<false>(packet, 0, target_field) {
            Ok(opt) => return opt.map(Cow::Borrowed),
            Err(WalkBail::MergedSubMsg) => {}
            Err(_) => return None,
        }
    }
    let mut pos = 0;
    let n = packet.len();
    let mut first: Option<&[u8]> = None;
    let mut merged: Option<Vec<u8>> = None;

    while pos < n {
        let (fnum, wt, next_pos) = read_tag_at(packet, pos)?;
        pos = next_pos;
        if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return None;
            }
            pos = if trusted {
                skip_value_opt(packet, pos, WIRE_SUB_MSG)?
            } else {
                validate_field0(packet, pos, 0).ok()?
            };
            continue;
        }
        if fnum == target_field && wt == WIRE_SUB_MSG {
            let (body, end) = read_len_slice(packet, pos, 0).ok()?;
            if let Some(ref mut acc) = merged {
                acc.extend_from_slice(body);
            } else if let Some(prev) = first {
                let mut acc = Vec::with_capacity(prev.len() + body.len());
                acc.extend_from_slice(prev);
                acc.extend_from_slice(body);
                merged = Some(acc);
            } else {
                first = Some(body);
            }
            pos = end;
            continue;
        }
        pos = skip_value_opt(packet, pos, wt)?;
    }

    if let Some(acc) = merged {
        Some(Cow::Owned(acc))
    } else {
        first.map(Cow::Borrowed)
    }
}

#[inline]
pub fn read_sub_msg_u32(packet: &[u8], target_field: u32) -> Option<Cow<'_, [u8]>> {
    read_sub_msg_u32_ex(packet, target_field, false)
}

/// Zero-allocation streaming scan of a single Field #0 `SchemaMeta` sub-message body.
/// Looks up `target_name` in field #2 (`WireMap<WireUint, WireString>`) returning its field number
/// (respecting last-write-wins for cleared/overwritten entries), without allocating any maps or strings.
fn scan_schema_meta_name(meta_body: &[u8], target_name: &[u8]) -> Option<u32> {
    let mut pos = 0;
    let n = meta_body.len();
    let mut matched: Option<u32> = None;

    while pos < n {
        let (fnum, wt, next_pos) = read_tag_at(meta_body, pos)?;
        pos = next_pos;
        if fnum == 2 && wt == WIRE_MAP {
            let (map_body, map_end) = read_len_slice(meta_body, pos, 0).ok()?;
            pos = map_end;
            if map_body.len() < 2 {
                continue;
            }
            let kt = map_body[0];
            let vt = map_body[1];
            if kt != WIRE_UINT || vt != WIRE_STRING {
                continue;
            }
            let (count, vn) = decode_varint(&map_body[2..])?;
            let mut mpos = 2 + vn;
            for _ in 0..count {
                let (k, kn) = decode_varint(&map_body[mpos..])?;
                mpos += kn;
                let (val_bytes, vend) = read_len_slice(map_body, mpos, 0).ok()?;
                mpos = vend;
                if k > 0 && k <= MAX_FIELD_NUMBER {
                    let k32 = k as u32;
                    if val_bytes == target_name {
                        matched = Some(k32);
                    } else if matched == Some(k32) {
                        // Later entry in the same map overwrote/cleared this field's name.
                        matched = None;
                    }
                }
            }
            continue;
        }
        pos = skip_value_opt(meta_body, pos, wt)?;
    }
    matched
}

/// Zero-allocation streaming scan of a Field #0 `SchemaMeta` sub-message body to find
/// `children[child_fnum]` inside field #3 (`WireMap<WireUint, WireSubMsg>`).
fn scan_schema_meta_child(meta_body: &[u8], child_fnum: u32) -> Option<&[u8]> {
    let mut pos = 0;
    let n = meta_body.len();
    let mut found: Option<&[u8]> = None;

    while pos < n {
        let (fnum, wt, next_pos) = read_tag_at(meta_body, pos)?;
        pos = next_pos;
        if fnum == 3 && wt == WIRE_MAP {
            let (map_body, map_end) = read_len_slice(meta_body, pos, 0).ok()?;
            pos = map_end;
            if map_body.len() < 2 {
                continue;
            }
            let kt = map_body[0];
            let vt = map_body[1];
            if kt != WIRE_UINT || vt != WIRE_SUB_MSG {
                continue;
            }
            let (count, vn) = decode_varint(&map_body[2..])?;
            let mut mpos = 2 + vn;
            for _ in 0..count {
                let (k, kn) = decode_varint(&map_body[mpos..])?;
                mpos += kn;
                let (val_bytes, vend) = read_len_slice(map_body, mpos, 0).ok()?;
                mpos = vend;
                if k == u64::from(child_fnum) {
                    found = Some(val_bytes);
                }
            }
            continue;
        }
        pos = skip_value_opt(meta_body, pos, wt)?;
    }
    found
}

/// Returns the first (or only) Field #0 body slice in `packet`, plus whether multiple Field #0
/// blocks exist (which falls back to full `SchemaMeta` merging).
#[inline]
fn find_single_field0_body(packet: &[u8]) -> (Option<&[u8]>, bool) {
    let mut pos = 0;
    let n = packet.len();
    let mut first: Option<&[u8]> = None;

    while pos < n {
        let Some((fnum, wt, next_pos)) = read_tag_at(packet, pos) else {
            return (None, true);
        };
        pos = next_pos;
        if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return (None, true);
            }
            let Ok((body, end)) = read_len_slice(packet, pos, 0) else {
                return (None, true);
            };
            if first.is_some() {
                return (first, true);
            }
            first = Some(body);
            pos = end;
            continue;
        }
        let Some(end) = skip_value_opt(packet, pos, wt) else {
            return (None, true);
        };
        pos = end;
    }
    (first, false)
}

/// Zero-allocation fast path for resolving a named/mixed dot-path (`"location.city"`) when each
/// message level has at most one Field #0 block and sub-messages are not split across tags.
/// Returns `Ok(Some((container_slice, final_field_num)))`, `Ok(None)` if definitely absent, or
/// `Err(())` to fall back to the full `SchemaMeta`-merging resolver.
fn resolve_named_dot_path_fast<'a>(
    packet: &'a [u8],
    path: &str,
    trusted: bool,
) -> Result<Option<(&'a [u8], u32)>, ()> {
    let mut cur = packet;
    let mut inherited_meta: Option<&'a [u8]> = None;
    let mut iter = path.split('.').peekable();

    while let Some(seg) = iter.next() {
        let (local_meta, multi_f0) = find_single_field0_body(cur);
        if multi_f0 {
            return Err(());
        }
        // If both inherited and local Field #0 exist, fall back to full merge semantics.
        let active_meta = match (inherited_meta, local_meta) {
            (Some(_), Some(_)) => return Err(()),
            (None, m) | (m, None) => m,
        };

        let fnum = if let Some(n) = parse_numeric_segment(seg) {
            n
        } else if let Some(n) = active_meta.and_then(|m| scan_schema_meta_name(m, seg.as_bytes())) {
            n
        } else if let Some(n) = parse_field_prefix_segment(seg) {
            n
        } else {
            return Ok(None);
        };

        if iter.peek().is_none() {
            return Ok(Some((cur, fnum)));
        }

        let next_child_meta = active_meta.and_then(|m| scan_schema_meta_child(m, fnum));
        match read_sub_msg_u32_ex(cur, fnum, trusted) {
            Some(Cow::Borrowed(sub)) => {
                cur = sub;
                inherited_meta = next_child_meta;
            }
            Some(Cow::Owned(_)) => return Err(()),
            None => return Ok(None),
        }
    }
    Ok(None)
}

/// Resolved target field inside a packet (possibly nested inside sub-messages).
pub struct ResolvedField<'a> {
    /// Sub-message bytes containing the final target field (borrowed zero-copy whenever possible).
    pub container: Cow<'a, [u8]>,
    /// Final field number within `container`.
    pub field_num: u32,
    /// Optional `SchemaMeta` for `container` (populated only when named navigation was needed
    /// or caller requests schema resolution).
    pub container_meta: Option<SchemaMeta>,
}

/// Resolves a dot-separated path (`'9.3'` or `'location.city'`) into `(container_bytes, final_field_num)`.
///
/// Purely numeric paths parse in a single pass with zero heap allocation and never touch Field #0.
#[inline]
pub fn resolve_dot_path_ex<'a>(
    packet: &'a [u8],
    path: &str,
    trusted: bool,
) -> Option<ResolvedField<'a>> {
    if path.is_empty() {
        return None;
    }

    let mut stack_nums = [0u32; 16];
    if let Some(count) = parse_numeric_dot_path(path, &mut stack_nums) {
        return resolve_numeric_slice(packet, &stack_nums[..count], trusted);
    }

    if let Ok(fast) = resolve_named_dot_path_fast(packet, path, trusted) {
        return fast.map(|(slice, field_num)| ResolvedField {
            container: Cow::Borrowed(slice),
            field_num,
            container_meta: None,
        });
    }

    resolve_mixed_segments(packet, path.split('.'), trusted)
}

#[inline]
pub fn resolve_dot_path<'a>(packet: &'a [u8], path: &str) -> Option<ResolvedField<'a>> {
    resolve_dot_path_ex(packet, path, false)
}

/// Resolves an iterator of path segments (used by `#>> text[]`).
pub fn resolve_array_path<'a, I, S>(packet: &'a [u8], segments: I) -> Option<ResolvedField<'a>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let collected: Vec<S> = segments.into_iter().collect();
    if collected.is_empty() {
        return None;
    }
    let mut stack_nums = [0u32; 16];
    if collected.len() <= stack_nums.len() {
        let mut ok = true;
        for (idx, s) in collected.iter().enumerate() {
            if let Some(n) = parse_numeric_segment(s.as_ref()) {
                stack_nums[idx] = n;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return resolve_numeric_slice(packet, &stack_nums[..collected.len()], false);
        }
    }
    resolve_mixed_segments(packet, collected.iter().map(AsRef::as_ref), false)
}

#[inline]
fn resolve_numeric_slice<'a>(
    packet: &'a [u8],
    nums: &[u32],
    trusted: bool,
) -> Option<ResolvedField<'a>> {
    let (&last, parents) = nums.split_last()?;
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(packet);

    for &fnum in parents {
        cur = match cur {
            Cow::Borrowed(slice) => read_sub_msg_u32_ex(slice, fnum, trusted)?,
            Cow::Owned(vec) => Cow::Owned(read_sub_msg_u32_ex(&vec, fnum, trusted)?.into_owned()),
        };
    }

    Some(ResolvedField {
        container: cur,
        field_num: last,
        container_meta: None,
    })
}

fn effective_meta(bytes: &[u8], inherited: Option<SchemaMeta>) -> Option<SchemaMeta> {
    match (inherited, read_field0_schema_meta(bytes)) {
        (None, None) => None,
        (Some(inh), None) => Some(inh),
        (None, Some(local)) => Some(local),
        (Some(inh), Some(local)) => Some(merge_schema_meta(Some(inh), local)),
    }
}

fn resolve_segment_num(seg: &str, meta: Option<&SchemaMeta>) -> Option<u32> {
    if let Some(n) = parse_numeric_segment(seg) {
        return Some(n);
    }
    if let Some(m) = meta {
        for (&k, name) in &m.fields {
            if name == seg {
                return Some(k);
            }
        }
    }
    parse_field_prefix_segment(seg)
}

fn resolve_mixed_segments<'a, 's, I>(
    packet: &'a [u8],
    segments: I,
    trusted: bool,
) -> Option<ResolvedField<'a>>
where
    I: IntoIterator<Item = &'s str>,
{
    resolve_mixed_segments_with_meta(packet, segments, None, trusted)
}

fn resolve_mixed_segments_with_meta<'a, 's, I>(
    packet: &'a [u8],
    segments: I,
    inherited_root: Option<SchemaMeta>,
    trusted: bool,
) -> Option<ResolvedField<'a>>
where
    I: IntoIterator<Item = &'s str>,
{
    let mut iter = segments.into_iter().peekable();
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(packet);
    let mut cur_meta = effective_meta(packet, inherited_root);

    while let Some(seg) = iter.next() {
        let fnum = resolve_segment_num(seg, cur_meta.as_ref())?;
        if iter.peek().is_none() {
            return Some(ResolvedField {
                container: cur,
                field_num: fnum,
                container_meta: cur_meta,
            });
        }
        let child_inherited = cur_meta
            .as_ref()
            .and_then(|m| m.children.get(&fnum).cloned());
        cur = match cur {
            Cow::Borrowed(slice) => read_sub_msg_u32_ex(slice, fnum, trusted)?,
            Cow::Owned(vec) => Cow::Owned(read_sub_msg_u32_ex(&vec, fnum, trusted)?.into_owned()),
        };
        cur_meta = effective_meta(&cur, child_inherited);
    }
    None
}

/// Resolves a dot-separated path using a pre-validated optional external Field #0 `ext_schema`
/// as the root `SchemaMeta` (any inline Field #0 in `packet` merges on top).
#[inline]
pub fn resolve_dot_path_with_schema_ex<'a>(
    packet: &'a [u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<ResolvedField<'a>> {
    let Some(schema_bytes) = ext_schema.filter(|s| !s.is_empty()) else {
        return resolve_dot_path_ex(packet, path, trusted);
    };
    if path.is_empty() {
        return None;
    }

    let mut stack_nums = [0u32; 16];
    if let Some(count) = parse_numeric_dot_path(path, &mut stack_nums) {
        return resolve_numeric_slice(packet, &stack_nums[..count], trusted);
    }

    let ext_meta = read_field0_schema_meta(schema_bytes);
    resolve_mixed_segments_with_meta(packet, path.split('.'), ext_meta, trusted)
}

#[inline]
fn read_wire_string(val_slice: &[u8], trusted: bool) -> Option<&str> {
    if trusted {
        let (bytes, _) = read_len_slice(val_slice, 0, 0).ok()?;
        // SAFETY: `trusted` is only set for native `omnibuf` values whose wire strings
        // were UTF-8 validated on input (`omnibuf_in` / `omnibuf_recv` / `bytea_to_omnibuf`).
        Some(unsafe { core::str::from_utf8_unchecked(bytes) })
    } else {
        read_str_slice(val_slice, 0).ok().map(|(s, _)| s)
    }
}

// ============================================================================
// Typed Zero-Decode Extractors
// ============================================================================

/// Extracts a `WireUint` / `WireFixed32` / `WireFixed64` field as `u64`.
#[inline]
pub fn get_uint_ex(packet: &[u8], path: &str, trusted: bool) -> Option<u64> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_UINT => decode_varint(val_slice).map(|(v, _)| v),
        WIRE_FIXED32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(raw)))
        }
        WIRE_FIXED64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(u64::from_le_bytes(raw))
        }
        _ => None,
    }
}

/// Extracts a `WireSint` / `WireSfixed32` / `WireSfixed64` field as `i64`.
#[inline]
pub fn get_int_ex(packet: &[u8], path: &str, trusted: bool) -> Option<i64> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_SINT => decode_varint(val_slice).map(|(v, _)| decode_zigzag(v)),
        WIRE_SFIXED32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(i64::from(i32::from_le_bytes(raw)))
        }
        WIRE_SFIXED64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(i64::from_le_bytes(raw))
        }
        _ => None,
    }
}

/// Extracts a `WireFloat32` / `WireFloat64` field as `f64`.
#[inline]
pub fn get_float_ex(packet: &[u8], path: &str, trusted: bool) -> Option<f64> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_FLOAT32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(f64::from(f32::from_bits(u32::from_le_bytes(raw))))
        }
        WIRE_FLOAT64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(f64::from_bits(u64::from_le_bytes(raw)))
        }
        _ => None,
    }
}

/// Extracts a `WireString` field (UTF-8 validated), borrowing directly when possible.
#[inline]
pub fn get_text_ex<'a>(packet: &'a [u8], path: &str, trusted: bool) -> Option<Cow<'a, str>> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    match resolved.container {
        Cow::Borrowed(slice) => {
            let (val_slice, wt) = locate_field_u32_ex(slice, resolved.field_num, trusted)?;
            if wt != WIRE_STRING {
                return None;
            }
            let s = read_wire_string(val_slice, trusted)?;
            Some(Cow::Borrowed(s))
        }
        Cow::Owned(vec) => {
            let (val_slice, wt) = locate_field_u32_ex(&vec, resolved.field_num, trusted)?;
            if wt != WIRE_STRING {
                return None;
            }
            let s = read_wire_string(val_slice, trusted)?;
            Some(Cow::Owned(s.to_owned()))
        }
    }
}

/// Extracts a `WireBytes` field.
#[inline]
pub fn get_bytes_ex(packet: &[u8], path: &str, trusted: bool) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    if wt != WIRE_BYTES {
        return None;
    }
    let (b, _) = read_len_slice(val_slice, 0, 0).ok()?;
    Some(b.to_vec())
}

/// Extracts a `WireBoolFalse` / `WireBoolTrue` field.
#[inline]
pub fn get_bool_ex(packet: &[u8], path: &str, trusted: bool) -> Option<bool> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (_, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_BOOL_FALSE => Some(false),
        WIRE_BOOL_TRUE => Some(true),
        _ => None,
    }
}

/// Extracts raw nested `WireSubMsg` bytes without decoding inner fields.
#[inline]
pub fn get_submsg_ex(packet: &[u8], path: &str, trusted: bool) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let sub = read_sub_msg_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    Some(sub.into_owned())
}

/// Extracts a nested `WireSubMsg` for the `-> text` operator, preserving child Field #0
/// `SchemaMeta` when available so chained named navigation (`payload -> 'location' ->> 'city'`)
/// resolves cleanly.
pub fn get_submsg_with_schema(packet: &[u8], path: &str) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path(packet, path)?;
    let sub = read_sub_msg_u32(&resolved.container, resolved.field_num)?;

    let container_meta = resolved
        .container_meta
        .or_else(|| read_field0_schema_meta(&resolved.container));
    let child_meta = container_meta
        .as_ref()
        .and_then(|m| m.children.get(&resolved.field_num));

    if let Some(cm) = child_meta {
        if (!cm.fields.is_empty() || !cm.children.is_empty())
            && read_field0_schema_meta(&sub).is_none()
        {
            let mut out = Vec::with_capacity(sub.len() + 64);
            if cm.append_field0(&mut out).is_ok() {
                out.extend_from_slice(&sub);
                return Some(out);
            }
        }
    }
    Some(sub.into_owned())
}

/// Extracts a top-level nested `WireSubMsg` by numeric field ID (`payload -> int`),
/// preserving child Field #0 metadata only if present in the parent's Field #0.
pub fn get_submsg_by_num(packet: &[u8], field_num: i32) -> Option<Vec<u8>> {
    if field_num <= 0 || u64::from(field_num as u32) > MAX_FIELD_NUMBER {
        return None;
    }
    let fnum = field_num as u32;
    let sub = read_sub_msg_u32(packet, fnum)?;
    Some(sub.into_owned())
}

/// Extracts a `WireUint` / `WireFixed32` / `WireFixed64` field as `u64` using an optional
/// pre-validated external Field #0 schema.
#[inline]
pub fn get_uint_with_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<u64> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_UINT => decode_varint(val_slice).map(|(v, _)| v),
        WIRE_FIXED32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(raw)))
        }
        WIRE_FIXED64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(u64::from_le_bytes(raw))
        }
        _ => None,
    }
}

/// Extracts a `WireSint` / `WireSfixed32` / `WireSfixed64` field as `i64` using an optional
/// pre-validated external Field #0 schema.
#[inline]
pub fn get_int_with_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<i64> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_SINT => decode_varint(val_slice).map(|(v, _)| decode_zigzag(v)),
        WIRE_SFIXED32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(i64::from(i32::from_le_bytes(raw)))
        }
        WIRE_SFIXED64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(i64::from_le_bytes(raw))
        }
        _ => None,
    }
}

/// Extracts a `WireFloat32` / `WireFloat64` field as `f64` using an optional pre-validated
/// external Field #0 schema.
#[inline]
pub fn get_float_with_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<f64> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_FLOAT32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(f64::from(f32::from_bits(u32::from_le_bytes(raw))))
        }
        WIRE_FLOAT64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(f64::from_bits(u64::from_le_bytes(raw)))
        }
        _ => None,
    }
}

/// Extracts a `WireString` field using an optional pre-validated external Field #0 schema.
#[inline]
pub fn get_text_with_schema_ex<'a>(
    packet: &'a [u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<Cow<'a, str>> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    match resolved.container {
        Cow::Borrowed(slice) => {
            let (val_slice, wt) = locate_field_u32_ex(slice, resolved.field_num, trusted)?;
            if wt != WIRE_STRING {
                return None;
            }
            let s = read_wire_string(val_slice, trusted)?;
            Some(Cow::Borrowed(s))
        }
        Cow::Owned(vec) => {
            let (val_slice, wt) = locate_field_u32_ex(&vec, resolved.field_num, trusted)?;
            if wt != WIRE_STRING {
                return None;
            }
            let s = read_wire_string(val_slice, trusted)?;
            Some(Cow::Owned(s.to_owned()))
        }
    }
}

/// Extracts a `WireBytes` field using an optional pre-validated external Field #0 schema.
#[inline]
pub fn get_bytes_with_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let (val_slice, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    if wt != WIRE_BYTES {
        return None;
    }
    let (b, _) = read_len_slice(val_slice, 0, 0).ok()?;
    Some(b.to_vec())
}

/// Extracts a `WireBoolFalse` / `WireBoolTrue` field using an optional pre-validated external
/// Field #0 schema.
#[inline]
pub fn get_bool_with_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<bool> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let (_, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    match wt {
        WIRE_BOOL_FALSE => Some(false),
        WIRE_BOOL_TRUE => Some(true),
        _ => None,
    }
}

/// Extracts raw nested `WireSubMsg` bytes using an optional pre-validated external Field #0 schema.
#[inline]
pub fn get_submsg_with_ext_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let sub = read_sub_msg_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    Some(sub.into_owned())
}

/// Returns the canonical OmniBuf wire type name at `path` using an optional pre-validated external
/// Field #0 schema.
#[inline]
pub fn get_wire_type_with_schema_ex(
    packet: &[u8],
    path: &str,
    ext_schema: Option<&[u8]>,
    trusted: bool,
) -> Option<&'static str> {
    let resolved = resolve_dot_path_with_schema_ex(packet, path, ext_schema, trusted)?;
    let (_, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    wire_type_name(wt)
}

/// Returns the canonical OmniBuf wire type name at `path`, or `None` if absent.
#[inline]
pub fn get_wire_type_ex(packet: &[u8], path: &str, trusted: bool) -> Option<&'static str> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (_, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    wire_type_name(wt)
}

/// Extracts any field at `resolved` as text (used by `->>` and `#>>`).
///
/// String fields borrow zero-copy on the fast path; scalar primitives format directly;
/// nested sub-messages, arrays, and maps render as canonical JSON.
#[inline]
pub fn extract_resolved_as_text_ex<'a>(
    resolved: ResolvedField<'a>,
    trusted: bool,
) -> Option<Cow<'a, str>> {
    let fnum = resolved.field_num;
    let container_meta = resolved.container_meta;

    match resolved.container {
        Cow::Borrowed(slice) => {
            let (val_slice, wt) = locate_field_u32_ex(slice, fnum, trusted)?;
            if wt == WIRE_STRING {
                let s = read_wire_string(val_slice, trusted)?;
                return Some(Cow::Borrowed(s));
            }
            extract_non_string_as_text(slice, fnum, val_slice, wt, container_meta).map(Cow::Owned)
        }
        Cow::Owned(vec) => {
            let (val_slice, wt) = locate_field_u32_ex(&vec, fnum, trusted)?;
            if wt == WIRE_STRING {
                let s = read_wire_string(val_slice, trusted)?;
                return Some(Cow::Owned(s.to_owned()));
            }
            extract_non_string_as_text(&vec, fnum, val_slice, wt, container_meta).map(Cow::Owned)
        }
    }
}

pub fn extract_resolved_as_text<'a>(resolved: ResolvedField<'a>) -> Option<Cow<'a, str>> {
    extract_resolved_as_text_ex(resolved, false)
}

fn format_float(f: f64) -> String {
    if f == 0.0 && f.is_sign_negative() {
        "-0".into()
    } else if f.is_nan() {
        "NaN".into()
    } else if f.is_infinite() {
        if f.is_sign_negative() {
            "-Infinity".into()
        } else {
            "Infinity".into()
        }
    } else {
        f.to_string()
    }
}

pub(crate) fn extract_non_string_as_text(
    container: &[u8],
    fnum: u32,
    val_slice: &[u8],
    wt: u8,
    container_meta: Option<SchemaMeta>,
) -> Option<String> {
    match wt {
        WIRE_UINT => {
            let (v, _) = decode_varint(val_slice)?;
            Some(v.to_string())
        }
        WIRE_SINT => {
            let (v, _) = decode_varint(val_slice)?;
            Some(decode_zigzag(v).to_string())
        }
        WIRE_BOOL_FALSE => Some("false".into()),
        WIRE_BOOL_TRUE => Some("true".into()),
        WIRE_FIXED32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(u32::from_le_bytes(raw).to_string())
        }
        WIRE_FIXED64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(u64::from_le_bytes(raw).to_string())
        }
        WIRE_SFIXED32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            Some(i32::from_le_bytes(raw).to_string())
        }
        WIRE_SFIXED64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            Some(i64::from_le_bytes(raw).to_string())
        }
        WIRE_FLOAT32 => {
            let raw: [u8; 4] = val_slice.get(..4)?.try_into().ok()?;
            let f = f32::from_bits(u32::from_le_bytes(raw));
            Some(format_float(f64::from(f)))
        }
        WIRE_FLOAT64 => {
            let raw: [u8; 8] = val_slice.get(..8)?.try_into().ok()?;
            let f = f64::from_bits(u64::from_le_bytes(raw));
            Some(format_float(f))
        }
        WIRE_BYTES => {
            let (b, _) = read_len_slice(val_slice, 0, 0).ok()?;
            Some(encode_base64(b))
        }
        WIRE_SUB_MSG => {
            let sub = read_sub_msg_u32(container, fnum)?;
            let meta = container_meta.or_else(|| read_field0_schema_meta(container));
            let child_meta = meta.as_ref().and_then(|m| m.children.get(&fnum));
            let opts = DecodeBlindOptions {
                inherited_schema: child_meta,
                ..Default::default()
            };
            let decoded = decode_blind_with_options(&sub, opts).ok()?;
            Some(stringify_blind_json(&decoded, None, false))
        }
        WIRE_ARRAY | WIRE_MAP | WIRE_EXTENDED => {
            let meta = container_meta.or_else(|| read_field0_schema_meta(container));
            let opts = DecodeBlindOptions {
                inherited_schema: meta.as_ref(),
                ..Default::default()
            };
            let decoded = decode_blind_with_options(container, opts).ok()?;
            let key = meta
                .as_ref()
                .and_then(|m| m.fields.get(&fnum).cloned())
                .unwrap_or_else(|| format!("field_{fnum}"));
            let val = decoded.get(&key)?;
            let mut single = std::collections::BTreeMap::new();
            single.insert("v".to_string(), val.clone());
            let wrapped = stringify_blind_json(&single, None, false);
            // Strip `{"v":` prefix and `}` suffix.
            wrapped
                .strip_prefix("{\"v\":")
                .and_then(|s| s.strip_suffix('}'))
                .map(str::to_owned)
        }
        _ => None,
    }
}

/// Extracts a field by dot-path as text (`payload ->> '9.3'` or `payload ->> 'location.city'`).
#[inline]
pub fn get_text_any_ex<'a>(packet: &'a [u8], path: &str, trusted: bool) -> Option<Cow<'a, str>> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    extract_resolved_as_text_ex(resolved, trusted)
}

/// Extracts a top-level field by integer ID as text (`payload ->> 1`).
#[inline]
pub fn get_text_any_by_num_ex(
    packet: &[u8],
    field_num: i32,
    trusted: bool,
) -> Option<Cow<'_, str>> {
    if field_num <= 0 || u64::from(field_num as u32) > MAX_FIELD_NUMBER {
        return None;
    }
    let resolved = ResolvedField {
        container: Cow::Borrowed(packet),
        field_num: field_num as u32,
        container_meta: None,
    };
    extract_resolved_as_text_ex(resolved, trusted)
}
