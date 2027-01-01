//! In-place top-level wire splicing (`omnibuf_splice_*`).
//!
//! Preserves untouched fields, unknown fields, and Field #0 metadata verbatim with zero-copy
//! range copies, deduplicates repeated tags for the target field, and strips cleared fields.

use omnibuf_core::validate_field0;
use omnibuf_core::wire::{
    append_tag, append_varint, encode_zigzag, read_tag_at, validate_value, MAX_FIELD_NUMBER,
    WIRE_BOOL_FALSE, WIRE_BOOL_TRUE, WIRE_FLOAT64, WIRE_SINT, WIRE_STRING, WIRE_SUB_MSG, WIRE_UINT,
};

fn check_field_num(field_num: i32) -> Result<u32, String> {
    if field_num <= 0 {
        return Err(format!("field_num must be positive, got {field_num}"));
    }
    let fnum = field_num as u32;
    if u64::from(fnum) > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&fnum) {
        return Err(format!("invalid OmniBuf field number {fnum}"));
    }
    Ok(fnum)
}

fn splice_single_field<F>(raw: &[u8], target: u32, mut emit: Option<F>) -> Result<Vec<u8>, String>
where
    F: FnMut(&mut Vec<u8>),
{
    let n = raw.len();
    let mut dst = Vec::with_capacity(n.saturating_add(32));
    let mut pos = 0usize;
    let mut clean_start = 0usize;
    let mut emitted = false;

    while pos < n {
        let field_start = pos;
        let (fnum, wt, after_tag) = read_tag_at(raw, pos)
            .ok_or_else(|| format!("invalid or truncated tag at byte {pos}"))?;
        pos = after_tag;

        let field_end = if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return Err(format!("invalid Field #0 wire type {wt}"));
            }
            validate_field0(raw, pos, 0).map_err(|e| e.to_string())?
        } else {
            validate_value(raw, pos, wt, 0).map_err(|e| e.to_string())?
        };
        pos = field_end;

        if fnum == target {
            if clean_start < field_start {
                dst.extend_from_slice(&raw[clean_start..field_start]);
            }
            if !emitted {
                if let Some(ref mut f) = emit {
                    f(&mut dst);
                }
                emitted = true;
            }
            clean_start = field_end;
        }
    }

    if clean_start < n {
        dst.extend_from_slice(&raw[clean_start..n]);
    }

    if !emitted {
        if let Some(ref mut f) = emit {
            f(&mut dst);
        }
    }

    Ok(dst)
}

pub fn splice_int(raw: &[u8], field_num: i32, val: i64) -> Result<Vec<u8>, String> {
    let fnum = check_field_num(field_num)?;
    splice_single_field(
        raw,
        fnum,
        Some(|dst: &mut Vec<u8>| {
            append_tag(dst, fnum, WIRE_SINT);
            append_varint(dst, encode_zigzag(val));
        }),
    )
}

pub fn splice_uint(raw: &[u8], field_num: i32, val: i64) -> Result<Vec<u8>, String> {
    let fnum = check_field_num(field_num)?;
    if val < 0 {
        return Err(format!(
            "omnibuf_splice_uint value must be non-negative, got {val}"
        ));
    }
    let u = val as u64;
    splice_single_field(
        raw,
        fnum,
        Some(|dst: &mut Vec<u8>| {
            append_tag(dst, fnum, WIRE_UINT);
            append_varint(dst, u);
        }),
    )
}

pub fn splice_text(raw: &[u8], field_num: i32, val: &str) -> Result<Vec<u8>, String> {
    let fnum = check_field_num(field_num)?;
    splice_single_field(
        raw,
        fnum,
        Some(|dst: &mut Vec<u8>| {
            append_tag(dst, fnum, WIRE_STRING);
            append_varint(dst, val.len() as u64);
            dst.extend_from_slice(val.as_bytes());
        }),
    )
}

pub fn splice_bool(raw: &[u8], field_num: i32, val: bool) -> Result<Vec<u8>, String> {
    let fnum = check_field_num(field_num)?;
    splice_single_field(
        raw,
        fnum,
        Some(|dst: &mut Vec<u8>| {
            append_tag(
                dst,
                fnum,
                if val { WIRE_BOOL_TRUE } else { WIRE_BOOL_FALSE },
            );
        }),
    )
}

pub fn splice_float(raw: &[u8], field_num: i32, val: f64) -> Result<Vec<u8>, String> {
    let fnum = check_field_num(field_num)?;
    splice_single_field(
        raw,
        fnum,
        Some(|dst: &mut Vec<u8>| {
            append_tag(dst, fnum, WIRE_FLOAT64);
            dst.extend_from_slice(&val.to_bits().to_le_bytes());
        }),
    )
}

pub fn splice_clear(raw: &[u8], field_num: i32) -> Result<Vec<u8>, String> {
    let fnum = check_field_num(field_num)?;
    splice_single_field::<fn(&mut Vec<u8>)>(raw, fnum, None)
}
