//! Table-returning `omnibuf_each(payload)` inspector.
//!
//! Emits `(field_num int, name text, wire_type text, value jsonb)` for each top-level
//! data field in the packet (skipping Field #0 schema metadata blocks).

use std::collections::BTreeMap;

use omnibuf_core::wire::{read_tag_at, validate_message, validate_value, WIRE_SUB_MSG};
use omnibuf_core::{
    decode_blind_with_options, read_field0_schema_meta, stringify_blind_json, validate_field0,
    DecodeBlindOptions,
};
use pgrx::JsonB;

use crate::path::wire_type_name;

/// One row yielded by `omnibuf_each`.
pub type EachRow = (i32, Option<String>, &'static str, JsonB);

/// Inspects all top-level user fields in `packet` and returns `(field_num, name, wire_type, value)`.
pub fn collect_each_rows(packet: &[u8]) -> Result<Vec<EachRow>, String> {
    validate_message(packet, 0).map_err(|e| format!("invalid omnibuf wire bytes: {e}"))?;

    let meta = read_field0_schema_meta(packet);
    let blind = decode_blind_with_options(
        packet,
        DecodeBlindOptions {
            inherited_schema: meta.as_ref(),
            ..Default::default()
        },
    )
    .map_err(|e| format!("failed to decode omnibuf packet: {e}"))?;

    // Track last wire type and preserve first-seen field order for deduplicated top-level fields.
    let mut order: Vec<u32> = Vec::new();
    let mut wire_types: BTreeMap<u32, u8> = BTreeMap::new();

    let mut pos = 0usize;
    let n = packet.len();
    while pos < n {
        let (fnum, wt, after_tag) =
            read_tag_at(packet, pos).ok_or_else(|| format!("invalid tag at byte {pos}"))?;
        pos = after_tag;
        if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return Err(format!("invalid Field #0 wire type {wt}"));
            }
            pos = validate_field0(packet, pos, 0).map_err(|e| e.to_string())?;
            continue;
        }
        pos = validate_value(packet, pos, wt, 0).map_err(|e| e.to_string())?;
        if !wire_types.contains_key(&fnum) {
            order.push(fnum);
        }
        wire_types.insert(fnum, wt);
    }

    let mut rows = Vec::with_capacity(order.len());
    for fnum in order {
        let wt = wire_types[&fnum];
        let wt_name = wire_type_name(wt).unwrap_or("unknown");
        let declared_name = meta.as_ref().and_then(|m| m.fields.get(&fnum).cloned());
        let lookup_key = declared_name
            .clone()
            .unwrap_or_else(|| format!("field_{fnum}"));

        let json_val = match blind.get(&lookup_key) {
            Some(bv) => {
                let mut single = BTreeMap::new();
                single.insert("v".to_string(), bv.clone());
                let json_str = stringify_blind_json(&single, None, false);
                let parsed: serde_json::Value = serde_json::from_str(&json_str)
                    .map_err(|e| format!("failed to parse decoded field JSON: {e}"))?;
                parsed.get("v").cloned().unwrap_or(serde_json::Value::Null)
            }
            None => serde_json::Value::Null,
        };

        rows.push((fnum as i32, declared_name, wt_name, JsonB(json_val)));
    }

    Ok(rows)
}
