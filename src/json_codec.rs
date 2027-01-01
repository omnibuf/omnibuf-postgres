//! JSON <-> OmniBuf v1 encoding/decoding and Field #0 `SchemaMeta` inspection.
//!
//! Mirrors `omnibuf-cli`'s schemaless JSON encoder:
//! - Explicit `"field_<N>"` keys preserve field number `N`.
//! - Named keys receive deterministic sequential field numbers (skipping reserved `19000..=19999`).
//! - `"base64:<...>"` strings encode as `WireBytes`.
//! - Field #0 (`omnibuf.v1.SchemaMeta`) is prepended by default (`self_describing = true`).

use std::collections::{BTreeMap, BTreeSet};

use omnibuf_core::wire::{
    append_tag, append_varint, encode_zigzag, MAX_FIELD_NUMBER, MAX_NESTING_DEPTH, WIRE_ARRAY,
    WIRE_BOOL_FALSE, WIRE_BOOL_TRUE, WIRE_BYTES, WIRE_FLOAT64, WIRE_SINT, WIRE_STRING,
    WIRE_SUB_MSG, WIRE_UINT,
};
use omnibuf_core::{
    decode_blind_json, decode_blind_with_options, read_field0_schema_meta, stringify_blind_json,
    DecodeBlindOptions, SchemaMeta,
};
use serde_json::{Map, Value};

fn parse_explicit_field_number(key: &str) -> Option<u32> {
    let rest = key.strip_prefix("field_")?;
    if rest.is_empty() || rest.starts_with('0') {
        return None;
    }
    let n: u64 = rest.parse().ok()?;
    if n == 0 || n > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&n) {
        return None;
    }
    Some(n as u32)
}

fn next_available_field_num(used: &mut BTreeSet<u32>, start: u32) -> u32 {
    let mut n = start.max(1);
    loop {
        if (19_000..=19_999).contains(&n) {
            n = 20_000;
        }
        if used.insert(n) {
            return n;
        }
        n += 1;
    }
}

fn decode_base64_literal(s: &str) -> Option<Vec<u8>> {
    let b64 = s.strip_prefix("base64:")?;
    decode_standard_base64(b64)
}

fn decode_standard_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let mut i = 0;
    while i < bytes.len() {
        let a = b64_val(bytes[i])?;
        let b = b64_val(bytes[i + 1])?;
        let c_byte = bytes[i + 2];
        let d_byte = bytes[i + 3];

        if c_byte == b'=' {
            if d_byte != b'=' || i + 4 != bytes.len() {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            break;
        }
        let c = b64_val(c_byte)?;
        if d_byte == b'=' {
            if i + 4 != bytes.len() {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            break;
        }
        let d = b64_val(d_byte)?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    Some(out)
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

struct FieldAssignment {
    key_to_num: BTreeMap<String, u32>,
    children: BTreeMap<u32, FieldAssignment>,
    meta: SchemaMeta,
}

fn collect_child_objects<'a>(val: &'a Value, dst: &mut Vec<&'a Map<String, Value>>) {
    match val {
        Value::Object(map) => dst.push(map),
        Value::Array(arr) => {
            for elem in arr {
                collect_child_objects(elem, dst);
            }
        }
        _ => {}
    }
}

fn build_field_assignment(objs: &[&Map<String, Value>], schema_depth: usize) -> FieldAssignment {
    let mut keys: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for obj in objs {
        for k in obj.keys() {
            if seen.insert(k.clone()) {
                keys.push(k.clone());
            }
        }
    }
    keys.sort();

    let mut used = BTreeSet::new();
    let mut key_to_num = BTreeMap::new();
    let mut meta = SchemaMeta::default();

    // First pass: reserve explicit "field_<N>" numbers.
    for k in &keys {
        if let Some(fnum) = parse_explicit_field_number(k) {
            if used.insert(fnum) {
                key_to_num.insert(k.clone(), fnum);
            }
        }
    }

    // Second pass: assign sequential numbers to named keys.
    let mut next_num = 1u32;
    for k in &keys {
        if key_to_num.contains_key(k) {
            continue;
        }
        let fnum = next_available_field_num(&mut used, next_num);
        next_num = fnum + 1;
        key_to_num.insert(k.clone(), fnum);
        meta.fields.insert(fnum, k.clone());
    }

    let mut children = BTreeMap::new();
    for k in &keys {
        let fnum = key_to_num[k];
        let mut child_objs = Vec::new();
        for obj in objs {
            if let Some(v) = obj.get(k) {
                collect_child_objects(v, &mut child_objs);
            }
        }
        if !child_objs.is_empty() {
            let child_assign = build_field_assignment(&child_objs, schema_depth + 2);
            if schema_depth + 3 <= MAX_NESTING_DEPTH
                && (!child_assign.meta.fields.is_empty() || !child_assign.meta.children.is_empty())
            {
                meta.children.insert(fnum, child_assign.meta.clone());
            }
            children.insert(fnum, child_assign);
        }
    }

    FieldAssignment {
        key_to_num,
        children,
        meta,
    }
}

enum NumKind {
    Uint(u64),
    Sint(i64),
    Float(f64),
}

fn classify_number(n: &serde_json::Number) -> Result<NumKind, String> {
    if let Some(u) = n.as_u64() {
        return Ok(NumKind::Uint(u));
    }
    if let Some(i) = n.as_i64() {
        return Ok(NumKind::Sint(i));
    }
    if let Some(f) = n.as_f64() {
        return Ok(NumKind::Float(f));
    }
    Err(format!("unsupported JSON number {n}"))
}

fn encode_object(
    obj: &Map<String, Value>,
    assign: &FieldAssignment,
    depth: usize,
) -> Result<Vec<u8>, String> {
    if depth > MAX_NESTING_DEPTH {
        return Err(format!(
            "nesting depth {depth} exceeds MAX_NESTING_DEPTH ({MAX_NESTING_DEPTH})"
        ));
    }
    let mut entries: Vec<(u32, &str, &Value)> = obj
        .iter()
        .filter_map(|(k, v)| assign.key_to_num.get(k).map(|&fnum| (fnum, k.as_str(), v)))
        .collect();
    entries.sort_by_key(|(fnum, _, _)| *fnum);

    let mut dst = Vec::with_capacity(64);
    for (fnum, key, val) in entries {
        let child_assign = assign.children.get(&fnum);
        encode_field(&mut dst, fnum, val, child_assign, depth)
            .map_err(|e| format!("field \"{key}\": {e}"))?;
    }
    Ok(dst)
}

fn encode_field(
    dst: &mut Vec<u8>,
    fnum: u32,
    val: &Value,
    child_assign: Option<&FieldAssignment>,
    depth: usize,
) -> Result<(), String> {
    match val {
        Value::Null => Ok(()),
        Value::Bool(b) => {
            append_tag(dst, fnum, if *b { WIRE_BOOL_TRUE } else { WIRE_BOOL_FALSE });
            Ok(())
        }
        Value::Number(n) => {
            match classify_number(n)? {
                NumKind::Uint(u) => {
                    append_tag(dst, fnum, WIRE_UINT);
                    append_varint(dst, u);
                }
                NumKind::Sint(i) => {
                    append_tag(dst, fnum, WIRE_SINT);
                    append_varint(dst, encode_zigzag(i));
                }
                NumKind::Float(f) => {
                    append_tag(dst, fnum, WIRE_FLOAT64);
                    dst.extend_from_slice(&f.to_bits().to_le_bytes());
                }
            }
            Ok(())
        }
        Value::String(s) => {
            if let Some(raw) = decode_base64_literal(s) {
                append_tag(dst, fnum, WIRE_BYTES);
                append_varint(dst, raw.len() as u64);
                dst.extend_from_slice(&raw);
            } else {
                append_tag(dst, fnum, WIRE_STRING);
                append_varint(dst, s.len() as u64);
                dst.extend_from_slice(s.as_bytes());
            }
            Ok(())
        }
        Value::Object(map) => {
            let owned;
            let assign = match child_assign {
                Some(a) => a,
                None => {
                    owned = build_field_assignment(&[map], 1);
                    &owned
                }
            };
            let sub_body = encode_object(map, assign, depth + 1)?;
            append_tag(dst, fnum, WIRE_SUB_MSG);
            append_varint(dst, sub_body.len() as u64);
            dst.extend_from_slice(&sub_body);
            Ok(())
        }
        Value::Array(items) => {
            let body = encode_array_body(items, child_assign, depth + 1, None)?;
            append_tag(dst, fnum, WIRE_ARRAY);
            append_varint(dst, body.len() as u64);
            dst.extend_from_slice(&body);
            Ok(())
        }
    }
}

fn infer_nested_array_hint(inner_arrays: &[&[Value]]) -> Option<u8> {
    let mut has_elem = false;
    let mut all_num = true;
    let mut all_uint = true;
    let mut all_int = true;
    let mut all_str = true;
    let mut all_b64 = true;
    let mut all_bool = true;
    let mut all_obj = true;
    let mut all_arr = true;

    for arr in inner_arrays {
        for e in *arr {
            if e.is_null() {
                continue;
            }
            has_elem = true;
            match e {
                Value::Number(n) => {
                    all_str = false;
                    all_bool = false;
                    all_obj = false;
                    all_arr = false;
                    match classify_number(n) {
                        Ok(NumKind::Uint(u)) => {
                            if u > i64::MAX as u64 {
                                all_int = false;
                            }
                        }
                        Ok(NumKind::Sint(_)) => {
                            all_uint = false;
                        }
                        _ => {
                            all_uint = false;
                            all_int = false;
                        }
                    }
                }
                Value::String(s) => {
                    all_num = false;
                    all_bool = false;
                    all_obj = false;
                    all_arr = false;
                    if all_b64 && decode_base64_literal(s).is_none() {
                        all_b64 = false;
                    }
                }
                Value::Bool(_) => {
                    all_num = false;
                    all_str = false;
                    all_obj = false;
                    all_arr = false;
                }
                Value::Object(_) => {
                    all_num = false;
                    all_str = false;
                    all_bool = false;
                    all_arr = false;
                }
                Value::Array(_) => {
                    all_num = false;
                    all_str = false;
                    all_bool = false;
                    all_obj = false;
                }
                Value::Null => {}
            }
        }
    }
    if !has_elem {
        return None;
    }
    if all_num {
        if all_uint {
            Some(WIRE_UINT)
        } else if all_int {
            Some(WIRE_SINT)
        } else {
            Some(WIRE_FLOAT64)
        }
    } else if all_str {
        if all_b64 {
            Some(WIRE_BYTES)
        } else {
            Some(WIRE_STRING)
        }
    } else if all_bool {
        Some(WIRE_BOOL_FALSE)
    } else if all_obj {
        Some(WIRE_SUB_MSG)
    } else if all_arr {
        Some(WIRE_ARRAY)
    } else {
        None
    }
}

fn encode_array_body(
    raw_elems: &[Value],
    shared_assign: Option<&FieldAssignment>,
    depth: usize,
    hint_wt: Option<u8>,
) -> Result<Vec<u8>, String> {
    if depth > MAX_NESTING_DEPTH {
        return Err(format!(
            "nesting depth {depth} exceeds MAX_NESTING_DEPTH ({MAX_NESTING_DEPTH})"
        ));
    }
    let elems: Vec<&Value> = raw_elems.iter().filter(|v| !v.is_null()).collect();
    if elems.is_empty() {
        let elem_wt = hint_wt.unwrap_or_else(|| {
            if shared_assign.is_some() {
                WIRE_SUB_MSG
            } else {
                WIRE_UINT
            }
        });
        let mut body = vec![elem_wt];
        append_varint(&mut body, 0);
        return Ok(body);
    }

    match elems[0] {
        Value::Bool(_) => {
            let mut body = Vec::with_capacity(2 + elems.len());
            body.push(WIRE_BOOL_FALSE);
            append_varint(&mut body, elems.len() as u64);
            for e in elems {
                let b = e.as_bool().ok_or("mixed types in boolean array")?;
                body.push(u8::from(b));
            }
            Ok(body)
        }
        Value::String(_) => {
            let mut strs = Vec::with_capacity(elems.len());
            let mut all_b64 = hint_wt != Some(WIRE_STRING);
            let mut decoded_bytes = Vec::with_capacity(elems.len());
            for e in elems {
                let s = e.as_str().ok_or("mixed types in string array")?;
                strs.push(s);
                if all_b64 {
                    if let Some(b) = decode_base64_literal(s) {
                        decoded_bytes.push(b);
                    } else {
                        all_b64 = false;
                    }
                }
            }
            let mut body = Vec::with_capacity(32);
            if all_b64 {
                body.push(WIRE_BYTES);
                append_varint(&mut body, decoded_bytes.len() as u64);
                for b in decoded_bytes {
                    append_varint(&mut body, b.len() as u64);
                    body.extend_from_slice(&b);
                }
            } else {
                body.push(WIRE_STRING);
                append_varint(&mut body, strs.len() as u64);
                for s in strs {
                    append_varint(&mut body, s.len() as u64);
                    body.extend_from_slice(s.as_bytes());
                }
            }
            Ok(body)
        }
        Value::Number(_) => {
            let mut all_uint = hint_wt != Some(WIRE_SINT) && hint_wt != Some(WIRE_FLOAT64);
            let mut all_int = hint_wt != Some(WIRE_FLOAT64);
            let mut u_vals = Vec::with_capacity(elems.len());
            let mut i_vals = Vec::with_capacity(elems.len());
            let mut f_vals = Vec::with_capacity(elems.len());

            for e in elems {
                let n = e.as_number().ok_or("mixed types in numeric array")?;
                match classify_number(n)? {
                    NumKind::Uint(u) => {
                        u_vals.push(u);
                        if u <= i64::MAX as u64 {
                            i_vals.push(u as i64);
                        } else {
                            all_int = false;
                            i_vals.push(0);
                        }
                        f_vals.push(u as f64);
                    }
                    NumKind::Sint(i) => {
                        all_uint = false;
                        u_vals.push(0);
                        i_vals.push(i);
                        f_vals.push(i as f64);
                    }
                    NumKind::Float(f) => {
                        all_uint = false;
                        all_int = false;
                        u_vals.push(0);
                        i_vals.push(0);
                        f_vals.push(f);
                    }
                }
            }

            let mut body = Vec::with_capacity(2 + u_vals.len() * 4);
            if all_uint {
                body.push(WIRE_UINT);
                append_varint(&mut body, u_vals.len() as u64);
                for u in u_vals {
                    append_varint(&mut body, u);
                }
            } else if all_int {
                body.push(WIRE_SINT);
                append_varint(&mut body, i_vals.len() as u64);
                for i in i_vals {
                    append_varint(&mut body, encode_zigzag(i));
                }
            } else {
                body.push(WIRE_FLOAT64);
                append_varint(&mut body, f_vals.len() as u64);
                for f in f_vals {
                    body.extend_from_slice(&f.to_bits().to_le_bytes());
                }
            }
            Ok(body)
        }
        Value::Object(_) => {
            let mut objs = Vec::with_capacity(elems.len());
            for e in elems {
                objs.push(e.as_object().ok_or("mixed types in object array")?);
            }
            let owned;
            let assign = match shared_assign {
                Some(a) => a,
                None => {
                    owned = build_field_assignment(&objs, 1);
                    &owned
                }
            };
            let mut body = Vec::with_capacity(64);
            body.push(WIRE_SUB_MSG);
            append_varint(&mut body, objs.len() as u64);
            for obj in objs {
                let sub = encode_object(obj, assign, depth + 1)?;
                append_varint(&mut body, sub.len() as u64);
                body.extend_from_slice(&sub);
            }
            Ok(body)
        }
        Value::Array(_) => {
            let mut inner_arrays = Vec::with_capacity(elems.len());
            for e in elems {
                let a = e.as_array().ok_or("mixed types in nested array")?;
                inner_arrays.push(a.as_slice());
            }
            let inner_hint = infer_nested_array_hint(&inner_arrays);
            let mut body = Vec::with_capacity(64);
            body.push(WIRE_ARRAY);
            append_varint(&mut body, inner_arrays.len() as u64);
            for inner in inner_arrays {
                let sub = encode_array_body(inner, shared_assign, depth + 1, inner_hint)?;
                append_varint(&mut body, sub.len() as u64);
                body.extend_from_slice(&sub);
            }
            Ok(body)
        }
        Value::Null => unreachable!("nulls filtered above"),
    }
}

/// Encodes a parsed `serde_json::Value` (must be a JSON object) into OmniBuf v1 wire bytes.
pub fn encode_json_value_to_omnibuf(val: &Value, self_describing: bool) -> Result<Vec<u8>, String> {
    let root = val
        .as_object()
        .ok_or_else(|| "top-level JSON value must be a JSON object".to_string())?;
    let assign = build_field_assignment(&[root], 1);
    let body = encode_object(root, &assign, 0)?;

    if self_describing && (!assign.meta.fields.is_empty() || !assign.meta.children.is_empty()) {
        let mut out = Vec::with_capacity(body.len() + 64);
        assign
            .meta
            .append_field0(&mut out)
            .map_err(|e| format!("failed to encode Field #0 metadata: {e}"))?;
        out.extend_from_slice(&body);
        Ok(out)
    } else {
        Ok(body)
    }
}

/// Parses a JSON string and encodes it into OmniBuf v1 wire bytes.
pub fn encode_json_str_to_omnibuf(
    json_str: &str,
    self_describing: bool,
) -> Result<Vec<u8>, String> {
    let val: Value = serde_json::from_str(json_str).map_err(|e| format!("invalid JSON: {e}"))?;
    encode_json_value_to_omnibuf(&val, self_describing)
}

/// Blind-decodes an OmniBuf v1 packet into a `serde_json::Value`.
pub fn decode_omnibuf_to_json_value(bytes: &[u8]) -> Result<Value, String> {
    let json_str = decode_blind_json(bytes).map_err(|e| e.to_string())?;
    serde_json::from_str(&json_str).map_err(|e| format!("invalid decoded JSON: {e}"))
}

/// Blind-decodes an OmniBuf v1 packet into a `serde_json::Value` using an optional external
/// Field #0 `schema` as the root `SchemaMeta` (any inline Field #0 in `bytes` merges on top).
pub fn decode_omnibuf_to_json_value_with_schema(
    bytes: &[u8],
    schema: Option<&[u8]>,
) -> Result<Value, String> {
    let ext_meta = match schema {
        Some(s) if !s.is_empty() => {
            crate::schema::validate_external_schema(s)?;
            read_field0_schema_meta(s)
        }
        _ => return decode_omnibuf_to_json_value(bytes),
    };
    let decoded = decode_blind_with_options(
        bytes,
        DecodeBlindOptions {
            inherited_schema: ext_meta.as_ref(),
            ..Default::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let json_str = stringify_blind_json(&decoded, None, false);
    serde_json::from_str(&json_str).map_err(|e| format!("invalid decoded JSON: {e}"))
}

fn schema_meta_to_json_value(meta: &SchemaMeta) -> Value {
    let mut obj = Map::new();
    obj.insert("type_name".into(), Value::String(meta.type_name.clone()));

    let mut fields_map = Map::new();
    for (&k, name) in &meta.fields {
        fields_map.insert(k.to_string(), Value::String(name.clone()));
    }
    obj.insert("fields".into(), Value::Object(fields_map));

    let mut children_map = Map::new();
    for (&k, child) in &meta.children {
        children_map.insert(k.to_string(), schema_meta_to_json_value(child));
    }
    obj.insert("children".into(), Value::Object(children_map));

    Value::Object(obj)
}

/// Extracts Field #0 `SchemaMeta` as a JSON value, or `None` if absent.
pub fn extract_schema_meta_json(bytes: &[u8]) -> Option<Value> {
    let meta = read_field0_schema_meta(bytes)?;
    Some(schema_meta_to_json_value(&meta))
}
