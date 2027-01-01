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
    if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = seg.parse().ok()?;
    if n == 0 || n > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&n) {
        return None;
    }
    Some(n as u32)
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
#[inline]
pub fn locate_field_u32(packet: &[u8], target_field: u32) -> Option<(&[u8], u8)> {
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
pub fn read_sub_msg_u32(packet: &[u8], target_field: u32) -> Option<Cow<'_, [u8]>> {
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
            pos = validate_field0(packet, pos, 0).ok()?;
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
/// Purely numeric paths never touch Field #0 and never allocate unless a repeated sub-message
/// segment must be merged.
pub fn resolve_dot_path<'a>(packet: &'a [u8], path: &str) -> Option<ResolvedField<'a>> {
    if path.is_empty() {
        return None;
    }

    // Fast path: check if all segments are numeric without allocating a Vec.
    let mut all_numeric = true;
    for seg in path.split('.') {
        if parse_numeric_segment(seg).is_none() {
            all_numeric = false;
            break;
        }
    }

    if all_numeric {
        return resolve_numeric_segments(packet, path.split('.'));
    }

    resolve_mixed_segments(packet, path.split('.'))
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
    if collected
        .iter()
        .all(|s| parse_numeric_segment(s.as_ref()).is_some())
    {
        return resolve_numeric_segments(packet, collected.iter().map(AsRef::as_ref));
    }
    resolve_mixed_segments(packet, collected.iter().map(AsRef::as_ref))
}

#[inline]
fn resolve_numeric_segments<'a, 's, I>(packet: &'a [u8], segments: I) -> Option<ResolvedField<'a>>
where
    I: IntoIterator<Item = &'s str>,
{
    let mut iter = segments.into_iter();
    let mut current_fnum = parse_numeric_segment(iter.next()?)?;
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(packet);

    for next_seg in iter {
        let next_fnum = parse_numeric_segment(next_seg)?;
        cur = match cur {
            Cow::Borrowed(slice) => read_sub_msg_u32(slice, current_fnum)?,
            Cow::Owned(vec) => Cow::Owned(read_sub_msg_u32(&vec, current_fnum)?.into_owned()),
        };
        current_fnum = next_fnum;
    }

    Some(ResolvedField {
        container: cur,
        field_num: current_fnum,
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

fn resolve_mixed_segments<'a, 's, I>(packet: &'a [u8], segments: I) -> Option<ResolvedField<'a>>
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
            Cow::Borrowed(slice) => read_sub_msg_u32(slice, fnum)?,
            Cow::Owned(vec) => Cow::Owned(read_sub_msg_u32(&vec, fnum)?.into_owned()),
        };
        cur_meta = effective_meta(&cur, child_inherited);
    }
    None
}

// ============================================================================
// Typed Zero-Decode Extractors
// ============================================================================

/// Extracts a `WireUint` / `WireFixed32` / `WireFixed64` field as `u64`.
pub fn get_uint(packet: &[u8], path: &str) -> Option<u64> {
    let resolved = resolve_dot_path(packet, path)?;
    let (val_slice, wt) = locate_field_u32(&resolved.container, resolved.field_num)?;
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
pub fn get_int(packet: &[u8], path: &str) -> Option<i64> {
    let resolved = resolve_dot_path(packet, path)?;
    let (val_slice, wt) = locate_field_u32(&resolved.container, resolved.field_num)?;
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
pub fn get_float(packet: &[u8], path: &str) -> Option<f64> {
    let resolved = resolve_dot_path(packet, path)?;
    let (val_slice, wt) = locate_field_u32(&resolved.container, resolved.field_num)?;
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
pub fn get_text<'a>(packet: &'a [u8], path: &str) -> Option<Cow<'a, str>> {
    let resolved = resolve_dot_path(packet, path)?;
    match resolved.container {
        Cow::Borrowed(slice) => {
            let (val_slice, wt) = locate_field_u32(slice, resolved.field_num)?;
            if wt != WIRE_STRING {
                return None;
            }
            let (s, _) = read_str_slice(val_slice, 0).ok()?;
            Some(Cow::Borrowed(s))
        }
        Cow::Owned(vec) => {
            let (val_slice, wt) = locate_field_u32(&vec, resolved.field_num)?;
            if wt != WIRE_STRING {
                return None;
            }
            let (s, _) = read_str_slice(val_slice, 0).ok()?;
            Some(Cow::Owned(s.to_owned()))
        }
    }
}

/// Extracts a `WireBytes` field.
pub fn get_bytes(packet: &[u8], path: &str) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path(packet, path)?;
    let (val_slice, wt) = locate_field_u32(&resolved.container, resolved.field_num)?;
    if wt != WIRE_BYTES {
        return None;
    }
    let (b, _) = read_len_slice(val_slice, 0, 0).ok()?;
    Some(b.to_vec())
}

/// Extracts a `WireBoolFalse` / `WireBoolTrue` field.
pub fn get_bool(packet: &[u8], path: &str) -> Option<bool> {
    let resolved = resolve_dot_path(packet, path)?;
    let (_, wt) = locate_field_u32(&resolved.container, resolved.field_num)?;
    match wt {
        WIRE_BOOL_FALSE => Some(false),
        WIRE_BOOL_TRUE => Some(true),
        _ => None,
    }
}

/// Extracts raw nested `WireSubMsg` bytes without decoding inner fields.
pub fn get_submsg(packet: &[u8], path: &str) -> Option<Vec<u8>> {
    let resolved = resolve_dot_path(packet, path)?;
    let sub = read_sub_msg_u32(&resolved.container, resolved.field_num)?;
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

/// Returns the canonical OmniBuf wire type name at `path`, or `None` if absent.
pub fn get_wire_type(packet: &[u8], path: &str) -> Option<&'static str> {
    let resolved = resolve_dot_path(packet, path)?;
    let (_, wt) = locate_field_u32(&resolved.container, resolved.field_num)?;
    wire_type_name(wt)
}

/// Extracts any field at `resolved` as text (used by `->>` and `#>>`).
///
/// String fields borrow zero-copy on the fast path; scalar primitives format directly;
/// nested sub-messages, arrays, and maps render as canonical JSON.
pub fn extract_resolved_as_text<'a>(resolved: ResolvedField<'a>) -> Option<Cow<'a, str>> {
    let fnum = resolved.field_num;
    let container_meta = resolved.container_meta;

    match resolved.container {
        Cow::Borrowed(slice) => {
            let (val_slice, wt) = locate_field_u32(slice, fnum)?;
            if wt == WIRE_STRING {
                let (s, _) = read_str_slice(val_slice, 0).ok()?;
                return Some(Cow::Borrowed(s));
            }
            extract_non_string_as_text(slice, fnum, val_slice, wt, container_meta).map(Cow::Owned)
        }
        Cow::Owned(vec) => {
            let (val_slice, wt) = locate_field_u32(&vec, fnum)?;
            if wt == WIRE_STRING {
                let (s, _) = read_str_slice(val_slice, 0).ok()?;
                return Some(Cow::Owned(s.to_owned()));
            }
            extract_non_string_as_text(&vec, fnum, val_slice, wt, container_meta).map(Cow::Owned)
        }
    }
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
pub fn get_text_any<'a>(packet: &'a [u8], path: &str) -> Option<Cow<'a, str>> {
    let resolved = resolve_dot_path(packet, path)?;
    extract_resolved_as_text(resolved)
}

/// Extracts a top-level field by integer ID as text (`payload ->> 1`).
#[inline]
pub fn get_text_any_by_num(packet: &[u8], field_num: i32) -> Option<Cow<'_, str>> {
    if field_num <= 0 || u64::from(field_num as u32) > MAX_FIELD_NUMBER {
        return None;
    }
    let resolved = ResolvedField {
        container: Cow::Borrowed(packet),
        field_num: field_num as u32,
        container_meta: None,
    };
    extract_resolved_as_text(resolved)
}
