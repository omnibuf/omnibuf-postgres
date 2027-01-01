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

#[inline]
fn parse_numeric_segment(seg: &str) -> Option<u32> {
    let bytes = seg.as_bytes();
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

/// Fast single-pass parser for purely numeric dot-separated paths (e.g. `"9.3"`).
/// Returns `Some(count)` with parsed field numbers written into `out[..count]`,
/// or `None` if any segment is non-numeric, invalid, or exceeds `out.len()`.
#[inline]
fn parse_numeric_dot_path<const N: usize>(path: &str, out: &mut [u32; N]) -> Option<usize> {
    let bytes = path.as_bytes();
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
fn parse_field_prefix_segment(seg: &str) -> Option<u32> {
    let rest = seg.strip_prefix("field_")?;
    if rest.is_empty() || rest.starts_with('0') {
        return None;
    }
    parse_numeric_segment(rest)
}

/// Scans `packet` using O(1) header hopping for the last occurrence of `target_field` (supporting
/// all 29-bit field numbers). Returns `(payload_slice_from_value_start, wire_type)`.
///
/// When `trusted` is `true` (native `omnibuf` columns already validated by `omnibuf_in`),
/// Field #0 blocks are skipped in O(1) via their length prefix instead of re-validating
/// the entire `SchemaMeta` map on every row.
#[inline]
pub fn locate_field_u32_ex(packet: &[u8], target_field: u32, trusted: bool) -> Option<(&[u8], u8)> {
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
            pos = if trusted {
                skip_value_opt(packet, pos, WIRE_SUB_MSG)?
            } else {
                validate_field0(packet, pos, 0).ok()?
            };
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
    let mut iter = segments.into_iter().peekable();
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(packet);
    let mut cur_meta = effective_meta(packet, None);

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

pub fn get_uint(packet: &[u8], path: &str) -> Option<u64> {
    get_uint_ex(packet, path, false)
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

pub fn get_int(packet: &[u8], path: &str) -> Option<i64> {
    get_int_ex(packet, path, false)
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

pub fn get_float(packet: &[u8], path: &str) -> Option<f64> {
    get_float_ex(packet, path, false)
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

#[inline]
pub fn get_text<'a>(packet: &'a [u8], path: &str) -> Option<Cow<'a, str>> {
    get_text_ex(packet, path, false)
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

pub fn get_bytes(packet: &[u8], path: &str) -> Option<Vec<u8>> {
    get_bytes_ex(packet, path, false)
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

pub fn get_bool(packet: &[u8], path: &str) -> Option<bool> {
    get_bool_ex(packet, path, false)
}

/// Extracts raw nested `WireSubMsg` bytes without decoding inner fields.
#[inline]
pub fn get_submsg_ex(packet: &[u8], path: &str, trusted: bool) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let sub = read_sub_msg_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    Some(sub.into_owned())
}

pub fn get_submsg(packet: &[u8], path: &str) -> Option<Vec<u8>> {
    get_submsg_ex(packet, path, false)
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

/// Returns the canonical OmniBuf wire type name at `path`, or `None` if absent.
#[inline]
pub fn get_wire_type_ex(packet: &[u8], path: &str, trusted: bool) -> Option<&'static str> {
    let resolved = resolve_dot_path_ex(packet, path, trusted)?;
    let (_, wt) = locate_field_u32_ex(&resolved.container, resolved.field_num, trusted)?;
    wire_type_name(wt)
}

pub fn get_wire_type(packet: &[u8], path: &str) -> Option<&'static str> {
    get_wire_type_ex(packet, path, false)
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

fn extract_non_string_as_text(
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

#[inline]
pub fn get_text_any<'a>(packet: &'a [u8], path: &str) -> Option<Cow<'a, str>> {
    get_text_any_ex(packet, path, false)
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

#[inline]
pub fn get_text_any_by_num(packet: &[u8], field_num: i32) -> Option<Cow<'_, str>> {
    get_text_any_by_num_ex(packet, field_num, false)
}
