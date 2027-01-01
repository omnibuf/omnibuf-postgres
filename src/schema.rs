//! External Field #0 (`omnibuf.v1.SchemaMeta`) extraction, stripping, validation, and attachment.
//!
//! Enables normalized split-schema storage where a single Field #0 `bytea` schema row is shared
//! across millions of compact `omnibuf` rows while retaining named path navigation and blind JSON
//! decoding.

use std::borrow::Cow;

use omnibuf_core::validate_field0;
use omnibuf_core::wire::{
    append_tag, append_varint, read_len_slice, read_tag_at, skip_value_opt, validate_value,
    WIRE_SUB_MSG,
};

use crate::path::read_leading_field0;

/// Validates that `schema` contains ONLY valid top-level Field #0 (`field_num == 0`,
/// `WireSubMsg`) block(s) with valid `SchemaMeta` payloads.
///
/// An empty slice (`schema.is_empty()`) is considered valid (representing "no external schema").
pub fn validate_external_schema(schema: &[u8]) -> Result<(), String> {
    let mut pos = 0usize;
    let n = schema.len();
    while pos < n {
        let (fnum, wt, after_tag) = read_tag_at(schema, pos)
            .ok_or_else(|| format!("invalid or truncated tag in external schema at byte {pos}"))?;
        if fnum != 0 {
            return Err(format!(
                "external schema must contain only Field #0 blocks, found field #{fnum} at byte {pos}"
            ));
        }
        if wt != WIRE_SUB_MSG {
            return Err(format!(
                "invalid Field #0 wire type {wt} in external schema at byte {pos}"
            ));
        }
        pos = validate_field0(schema, after_tag, 0)
            .map_err(|e| format!("invalid external Field #0 schema: {e}"))?;
    }
    Ok(())
}

/// Fast validation for a single-block external schema, returning `Ok(Some(f0_body))` when `schema`
/// consists of exactly one valid Field #0 block, `Ok(None)` when `schema` consists of zero or
/// multiple valid Field #0 blocks, or `Err` if `schema` is malformed or contains non-Field-#0 data.
pub(crate) fn validate_and_inspect_external_schema(schema: &[u8]) -> Result<Option<&[u8]>, String> {
    if schema.is_empty() {
        return Ok(None);
    }
    if let Some((f0_body, f0_val_pos, after_f0)) = read_leading_field0(schema) {
        if after_f0 == schema.len() {
            validate_field0(schema, f0_val_pos, 0)
                .map_err(|e| format!("invalid external Field #0 schema: {e}"))?;
            return Ok(Some(f0_body));
        }
    }
    validate_external_schema(schema)?;
    Ok(None)
}

/// Extracts all top-level Field #0 (`field_num == 0`, `WireSubMsg`) wire block(s) from `payload`
/// in canonical OmniBuf v1 wire format (`0x19 || ByteLen || SchemaMeta_body`, concatenated if
/// multiple top-level Field #0 blocks exist). Returns `Ok(None)` if `payload` has no Field #0.
pub fn extract_schema(payload: &[u8], trusted: bool) -> Result<Option<Vec<u8>>, String> {
    let mut pos = 0usize;
    let n = payload.len();
    let mut out: Option<Vec<u8>> = None;

    while pos < n {
        let (fnum, wt, after_tag) = read_tag_at(payload, pos)
            .ok_or_else(|| format!("invalid or truncated tag at byte {pos}"))?;
        if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return Err(format!("invalid Field #0 wire type {wt} at byte {pos}"));
            }
            if !trusted {
                validate_field0(payload, after_tag, 0)
                    .map_err(|e| format!("invalid Field #0 schema: {e}"))?;
            }
            let (body, field_end) = read_len_slice(payload, after_tag, 0)
                .map_err(|e| format!("invalid Field #0 length at byte {after_tag}: {e}"))?;
            let dst = out.get_or_insert_with(|| Vec::with_capacity(body.len() + 8));
            append_tag(dst, 0, WIRE_SUB_MSG);
            append_varint(dst, body.len() as u64);
            dst.extend_from_slice(body);
            pos = field_end;
        } else {
            pos = if trusted {
                skip_value_opt(payload, after_tag, wt)
                    .ok_or_else(|| format!("invalid field payload at byte {after_tag}"))?
            } else {
                validate_value(payload, after_tag, wt, 0)
                    .map_err(|e| format!("invalid omnibuf wire bytes: {e}"))?
            };
        }
    }

    Ok(out)
}

/// Checks whether `payload[pos..]` contains any top-level `field_num == 0` tag (trusted fast scan).
#[inline]
fn has_any_field0_trusted(payload: &[u8], mut pos: usize) -> Result<bool, String> {
    let n = payload.len();
    while pos < n {
        let (fnum, wt, after_tag) = read_tag_at(payload, pos)
            .ok_or_else(|| format!("invalid or truncated tag at byte {pos}"))?;
        if fnum == 0 {
            return Ok(true);
        }
        pos = skip_value_opt(payload, after_tag, wt)
            .ok_or_else(|| format!("invalid field payload at byte {after_tag}"))?;
    }
    Ok(false)
}

/// Strips all top-level Field #0 blocks from `payload`, preserving every other field verbatim in
/// original wire order.
///
/// Fast paths (zero intermediate allocation):
/// - If `payload` starts with a single leading Field #0 and has no other `field_num == 0` tags,
///   returns `Cow::Borrowed(&payload[f0_end..])`.
/// - If `payload` contains no Field #0 blocks, returns `Cow::Borrowed(payload)`.
pub fn strip_schema<'a>(payload: &'a [u8], trusted: bool) -> Result<Cow<'a, [u8]>, String> {
    if trusted {
        if let Some((_, _, after_f0)) = read_leading_field0(payload) {
            if !has_any_field0_trusted(payload, after_f0)? {
                return Ok(Cow::Borrowed(&payload[after_f0..]));
            }
        }
    }

    let n = payload.len();
    let mut pos = 0usize;
    let mut clean_start = 0usize;
    let mut found_f0 = false;
    let mut out: Option<Vec<u8>> = None;

    while pos < n {
        let field_start = pos;
        let (fnum, wt, after_tag) = read_tag_at(payload, pos)
            .ok_or_else(|| format!("invalid or truncated tag at byte {pos}"))?;

        let field_end = if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return Err(format!("invalid Field #0 wire type {wt} at byte {pos}"));
            }
            if trusted {
                skip_value_opt(payload, after_tag, WIRE_SUB_MSG)
                    .ok_or_else(|| format!("invalid Field #0 length at byte {after_tag}"))?
            } else {
                validate_field0(payload, after_tag, 0)
                    .map_err(|e| format!("invalid Field #0 schema: {e}"))?
            }
        } else if trusted {
            skip_value_opt(payload, after_tag, wt)
                .ok_or_else(|| format!("invalid field payload at byte {after_tag}"))?
        } else {
            validate_value(payload, after_tag, wt, 0)
                .map_err(|e| format!("invalid omnibuf wire bytes: {e}"))?
        };
        pos = field_end;

        if fnum == 0 {
            if !found_f0 && field_start == 0 {
                found_f0 = true;
                clean_start = field_end;
            } else {
                let dst = out.get_or_insert_with(|| Vec::with_capacity(n));
                if clean_start < field_start {
                    dst.extend_from_slice(&payload[clean_start..field_start]);
                }
                found_f0 = true;
                clean_start = field_end;
            }
        }
    }

    if let Some(mut dst) = out {
        if clean_start < n {
            dst.extend_from_slice(&payload[clean_start..n]);
        }
        Ok(Cow::Owned(dst))
    } else if found_f0 {
        Ok(Cow::Borrowed(&payload[clean_start..]))
    } else {
        Ok(Cow::Borrowed(payload))
    }
}

/// Validates external Field #0 `schema`, strips any existing top-level Field #0 from `payload`,
/// and returns `schema || stripped_payload`.
///
/// If `schema` is empty, returns `payload` unchanged.
pub fn attach_schema<'a>(
    payload: &'a [u8],
    schema: &[u8],
    trusted: bool,
) -> Result<Cow<'a, [u8]>, String> {
    if schema.is_empty() {
        return Ok(Cow::Borrowed(payload));
    }
    validate_external_schema(schema)?;
    let stripped = strip_schema(payload, trusted)?;
    let mut out = Vec::with_capacity(schema.len() + stripped.len());
    out.extend_from_slice(schema);
    out.extend_from_slice(&stripped);
    Ok(Cow::Owned(out))
}
