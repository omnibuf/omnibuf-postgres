//! PostgreSQL extension for the OmniBuf v1 binary serialization format.
//!
//! Provides:
//! - Native TOAST-able `omnibuf` varlena data type validated on input (`omnibuf_in` / `omnibuf_recv`).
//! - Casts between `omnibuf`, `bytea`, and `jsonb`.
//! - Shared SQL Contract functions across both `omnibuf` and `bytea` overloads.
//! - Zero-decode header-hopping operators (`->`, `->>`, `#>>`) suitable for expression indexes.
//! - Top-level in-place wire splicing (`omnibuf_splice_*`) preserving untouched/unknown fields.
//! - Table-returning `omnibuf_each(payload)` field inspector.

mod each;
mod fast_pg;
mod json_codec;
mod path;
mod pg_type;
mod schema;
mod splice;

use omnibuf_core::wire::validate_message;
use pgrx::callconv::{BoxRet, FcInfo};
use pgrx::datum::Datum;
use pgrx::pgrx_sql_entity_graph::metadata::{
    ArgumentError, ReturnsError, ReturnsRef, SqlMappingRef, SqlTranslatable, TypeOrigin,
};
use pgrx::prelude::*;
use pgrx::varlena::rust_str_to_text_p;
use pgrx::JsonB;

pub use crate::pg_type::{OmniBuf, OmniBufBuf};

::pgrx::pg_module_magic!(name, version);

/// Zero-copy `text` return wrapper copying directly into PostgreSQL's `CurrentMemoryContext`
/// without an intermediate Rust `String` heap allocation on borrowed `WireString` fast paths.
pub struct PgText(PgBox<pg_sys::varlena>);

impl PgText {
    #[inline]
    pub fn new(s: &str) -> Self {
        Self(rust_str_to_text_p(s))
    }
}

// SAFETY: `rust_str_to_text_p` allocates a valid PostgreSQL `text` varlena in `CurrentMemoryContext`.
unsafe impl BoxRet for PgText {
    unsafe fn box_into<'fcx>(self, fcinfo: &mut FcInfo<'fcx>) -> Datum<'fcx> {
        unsafe { fcinfo.return_raw_datum(pg_sys::Datum::from(self.0.into_pg())) }
    }
}

// SAFETY: Maps directly to built-in PostgreSQL `text`.
unsafe impl SqlTranslatable for PgText {
    const TYPE_IDENT: &'static str = "text";
    const TYPE_ORIGIN: TypeOrigin = TypeOrigin::External;
    const ARGUMENT_SQL: Result<SqlMappingRef, ArgumentError> = Ok(SqlMappingRef::literal("text"));
    const RETURN_SQL: Result<ReturnsRef, ReturnsError> =
        Ok(ReturnsRef::One(SqlMappingRef::literal("text")));
}

// ============================================================================
// Validation
// ============================================================================

/// Validates OmniBuf v1 structure, UTF-8 strings, nesting depth (`<= 32`), and Field #0.
/// Never throws on corrupt bytes.
#[pg_extern(name = "omnibuf_valid", immutable, strict, parallel_safe)]
pub fn omnibuf_valid_native(payload: OmniBuf<'_>) -> bool {
    validate_message(payload.as_bytes(), 0).is_ok()
}

/// Validates raw `bytea` as an OmniBuf v1 packet without throwing on corrupt bytes.
#[pg_extern(name = "omnibuf_valid", immutable, strict, parallel_safe)]
pub fn omnibuf_valid_bytea(payload: Bytea<'_>) -> bool {
    validate_message(payload.as_bytes(), 0).is_ok()
}

// ============================================================================
// JSONB Conversion & Schema Inspection
// ============================================================================

/// Blind-decodes an `omnibuf` value to `jsonb` using Field #0 names when present or `field_<N>`.
#[pg_extern(name = "omnibuf_to_json", immutable, strict, parallel_safe)]
pub fn omnibuf_to_json_native(payload: OmniBuf<'_>) -> JsonB {
    let val = json_codec::decode_omnibuf_to_json_value(payload.as_bytes())
        .unwrap_or_else(|e| pgrx::error!("omnibuf_to_json failed: {e}"));
    JsonB(val)
}

/// Blind-decodes raw `bytea` OmniBuf v1 wire bytes to `jsonb`.
#[pg_extern(name = "omnibuf_to_json", immutable, strict, parallel_safe)]
pub fn omnibuf_to_json_bytea(payload: Bytea<'_>) -> JsonB {
    let val = json_codec::decode_omnibuf_to_json_value(payload.as_bytes())
        .unwrap_or_else(|e| pgrx::error!("omnibuf_to_json failed: {e}"));
    JsonB(val)
}

/// Blind-decodes an `omnibuf` value to `jsonb` using an external Field #0 `schema` `bytea` as the
/// root `SchemaMeta` (any inline Field #0 in `payload` merges on top).
#[pg_extern(name = "omnibuf_to_json", immutable, parallel_safe)]
pub fn omnibuf_to_json_native_with_schema(
    payload: Option<OmniBuf<'_>>,
    schema_bytes: Option<Bytea<'_>>,
) -> Option<JsonB> {
    let payload = payload?;
    let val = json_codec::decode_omnibuf_to_json_value_with_schema(
        payload.as_bytes(),
        schema_bytes.as_ref().map(|s| s.as_bytes()),
    )
    .unwrap_or_else(|e| pgrx::error!("omnibuf_to_json failed: {e}"));
    Some(JsonB(val))
}

/// Blind-decodes raw `bytea` OmniBuf v1 wire bytes to `jsonb` using an external Field #0 `schema`.
#[pg_extern(name = "omnibuf_to_json", immutable, parallel_safe)]
pub fn omnibuf_to_json_bytea_with_schema(
    payload: Option<Bytea<'_>>,
    schema_bytes: Option<Bytea<'_>>,
) -> Option<JsonB> {
    let payload = payload?;
    let val = json_codec::decode_omnibuf_to_json_value_with_schema(
        payload.as_bytes(),
        schema_bytes.as_ref().map(|s| s.as_bytes()),
    )
    .unwrap_or_else(|e| pgrx::error!("omnibuf_to_json failed: {e}"));
    Some(JsonB(val))
}

/// Encodes a `jsonb` object into `omnibuf` wire bytes (Field #0 enabled by default).
#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_from_json(val: JsonB, self_describing: default!(bool, true)) -> OmniBufBuf {
    let bytes = json_codec::encode_json_value_to_omnibuf(&val.0, self_describing)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_from_json failed: {e}"));
    OmniBufBuf(bytes)
}

/// Encodes a JSON text string into `omnibuf` wire bytes (Field #0 enabled by default).
#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_from_json_text(val: &str, self_describing: default!(bool, true)) -> OmniBufBuf {
    let bytes = json_codec::encode_json_str_to_omnibuf(val, self_describing)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_from_json_text failed: {e}"));
    OmniBufBuf(bytes)
}

/// Extracts Field #0 `SchemaMeta` (`type_name`, `fields`, `children`) as `jsonb`, or `NULL` if absent.
#[pg_extern(name = "omnibuf_schema", immutable, strict, parallel_safe)]
pub fn omnibuf_schema_native(payload: OmniBuf<'_>) -> Option<JsonB> {
    json_codec::extract_schema_meta_json(payload.as_bytes()).map(JsonB)
}

/// Extracts Field #0 `SchemaMeta` from raw `bytea` as `jsonb`, or `NULL` if absent.
#[pg_extern(name = "omnibuf_schema", immutable, strict, parallel_safe)]
pub fn omnibuf_schema_bytea(payload: Bytea<'_>) -> Option<JsonB> {
    json_codec::extract_schema_meta_json(payload.as_bytes()).map(JsonB)
}

// ============================================================================
// External Field #0 Schema Splitting & Attachment
// ============================================================================

/// Extracts all top-level Field #0 `SchemaMeta` wire block(s) in canonical OmniBuf v1 wire format
/// (`0x19 || ByteLen || SchemaMeta_body`), or returns `NULL` if `payload` has no Field #0.
#[pg_extern(name = "omnibuf_extract_schema", immutable, strict, parallel_safe)]
pub fn omnibuf_extract_schema_native(payload: OmniBuf<'_>) -> Option<Vec<u8>> {
    schema::extract_schema(payload.as_bytes(), true)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_extract_schema failed: {e}"))
}

/// Extracts all top-level Field #0 `SchemaMeta` wire block(s) from raw `bytea`, or `NULL` if absent.
#[pg_extern(name = "omnibuf_extract_schema", immutable, strict, parallel_safe)]
pub fn omnibuf_extract_schema_bytea(payload: Bytea<'_>) -> Option<Vec<u8>> {
    schema::extract_schema(payload.as_bytes(), false)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_extract_schema failed: {e}"))
}

/// Strips all top-level Field #0 blocks from `payload`, preserving every other field verbatim.
#[pg_extern(name = "omnibuf_strip_schema", immutable, strict, parallel_safe)]
pub fn omnibuf_strip_schema_native(payload: OmniBuf<'_>) -> OmniBuf<'static> {
    let stripped = schema::strip_schema(payload.as_bytes(), true)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_strip_schema failed: {e}"));
    OmniBuf::from_validated_slice(&stripped)
}

/// Strips all top-level Field #0 blocks from raw `bytea`, preserving every other field verbatim.
#[pg_extern(name = "omnibuf_strip_schema", immutable, strict, parallel_safe)]
pub fn omnibuf_strip_schema_bytea(payload: Bytea<'_>) -> Vec<u8> {
    schema::strip_schema(payload.as_bytes(), false)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_strip_schema failed: {e}"))
        .into_owned()
}

/// Validates external Field #0 `schema`, strips any existing top-level Field #0 from `payload`,
/// and returns `schema || stripped_payload`. Returns `NULL` if `payload` is `NULL`, or `payload`
/// unchanged if `schema` is `NULL` or empty.
#[pg_extern(name = "omnibuf_attach_schema", immutable, parallel_safe)]
pub fn omnibuf_attach_schema_native(
    payload: Option<OmniBuf<'_>>,
    schema_bytes: Option<Bytea<'_>>,
) -> Option<OmniBuf<'static>> {
    let payload = payload?;
    let Some(s) = schema_bytes else {
        return Some(OmniBuf::from_validated_slice(payload.as_bytes()));
    };
    let attached = schema::attach_schema(payload.as_bytes(), s.as_bytes(), true)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_attach_schema failed: {e}"));
    Some(OmniBuf::from_validated_slice(&attached))
}

/// Attaches a validated external Field #0 `schema` to raw `bytea` payload.
#[pg_extern(name = "omnibuf_attach_schema", immutable, parallel_safe)]
pub fn omnibuf_attach_schema_bytea(
    payload: Option<Bytea<'_>>,
    schema_bytes: Option<Bytea<'_>>,
) -> Option<Vec<u8>> {
    let payload = payload?;
    let Some(s) = schema_bytes else {
        return Some(payload.as_bytes().to_vec());
    };
    let attached = schema::attach_schema(payload.as_bytes(), s.as_bytes(), false)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_attach_schema failed: {e}"));
    Some(attached.into_owned())
}

// ============================================================================
// In-Place Top-Level Wire Splicing (omnibuf & bytea overloads)
// ============================================================================

#[pg_extern(name = "omnibuf_splice_int", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_int_native(payload: OmniBuf<'_>, field_num: i32, val: i64) -> OmniBufBuf {
    let out = splice::splice_int(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_int failed: {e}"));
    OmniBufBuf(out)
}

#[pg_extern(name = "omnibuf_splice_int", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_int_bytea(payload: Bytea<'_>, field_num: i32, val: i64) -> Vec<u8> {
    splice::splice_int(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_int failed: {e}"))
}

#[pg_extern(name = "omnibuf_splice_uint", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_uint_native(payload: OmniBuf<'_>, field_num: i32, val: i64) -> OmniBufBuf {
    let out = splice::splice_uint(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_uint failed: {e}"));
    OmniBufBuf(out)
}

#[pg_extern(name = "omnibuf_splice_uint", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_uint_bytea(payload: Bytea<'_>, field_num: i32, val: i64) -> Vec<u8> {
    splice::splice_uint(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_uint failed: {e}"))
}

#[pg_extern(name = "omnibuf_splice_text", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_text_native(payload: OmniBuf<'_>, field_num: i32, val: &str) -> OmniBufBuf {
    let out = splice::splice_text(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_text failed: {e}"));
    OmniBufBuf(out)
}

#[pg_extern(name = "omnibuf_splice_text", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_text_bytea(payload: Bytea<'_>, field_num: i32, val: &str) -> Vec<u8> {
    splice::splice_text(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_text failed: {e}"))
}

#[pg_extern(name = "omnibuf_splice_bool", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_bool_native(payload: OmniBuf<'_>, field_num: i32, val: bool) -> OmniBufBuf {
    let out = splice::splice_bool(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_bool failed: {e}"));
    OmniBufBuf(out)
}

#[pg_extern(name = "omnibuf_splice_bool", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_bool_bytea(payload: Bytea<'_>, field_num: i32, val: bool) -> Vec<u8> {
    splice::splice_bool(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_bool failed: {e}"))
}

#[pg_extern(name = "omnibuf_splice_float", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_float_native(payload: OmniBuf<'_>, field_num: i32, val: f64) -> OmniBufBuf {
    let out = splice::splice_float(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_float failed: {e}"));
    OmniBufBuf(out)
}

#[pg_extern(name = "omnibuf_splice_float", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_float_bytea(payload: Bytea<'_>, field_num: i32, val: f64) -> Vec<u8> {
    splice::splice_float(payload.as_bytes(), field_num, val)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_float failed: {e}"))
}

#[pg_extern(name = "omnibuf_splice_clear", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_clear_native(payload: OmniBuf<'_>, field_num: i32) -> OmniBufBuf {
    let out = splice::splice_clear(payload.as_bytes(), field_num)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_clear failed: {e}"));
    OmniBufBuf(out)
}

#[pg_extern(name = "omnibuf_splice_clear", immutable, strict, parallel_safe)]
pub fn omnibuf_splice_clear_bytea(payload: Bytea<'_>, field_num: i32) -> Vec<u8> {
    splice::splice_clear(payload.as_bytes(), field_num)
        .unwrap_or_else(|e| pgrx::error!("omnibuf_splice_clear failed: {e}"))
}

// ============================================================================
// Table-Returning Inspector: omnibuf_each
// ============================================================================

/// Returns one row `(field_num, name, wire_type, value)` per top-level field in `payload`.
#[pg_extern(name = "omnibuf_each", immutable, strict, parallel_safe)]
pub fn omnibuf_each_native(
    payload: OmniBuf<'_>,
) -> TableIterator<
    'static,
    (
        name!(field_num, i32),
        name!(name, Option<String>),
        name!(wire_type, &'static str),
        name!(value, JsonB),
    ),
> {
    let rows = each::collect_each_rows(payload.as_bytes())
        .unwrap_or_else(|e| pgrx::error!("omnibuf_each failed: {e}"));
    TableIterator::new(rows)
}

#[pg_extern(name = "omnibuf_each", immutable, strict, parallel_safe)]
pub fn omnibuf_each_bytea(
    payload: Bytea<'_>,
) -> TableIterator<
    'static,
    (
        name!(field_num, i32),
        name!(name, Option<String>),
        name!(wire_type, &'static str),
        name!(value, JsonB),
    ),
> {
    let rows = each::collect_each_rows(payload.as_bytes())
        .unwrap_or_else(|e| pgrx::error!("omnibuf_each failed: {e}"));
    TableIterator::new(rows)
}

// ============================================================================
// Operator Backing Functions (#>>; -> and ->> live in `fast_pg.rs`)
// ============================================================================

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_op_hash_arrow2(payload: OmniBuf<'_>, segments: Array<'_, &str>) -> Option<PgText> {
    let mut segs = Vec::with_capacity(segments.len());
    for seg in segments.iter() {
        segs.push(seg?);
    }
    let resolved = path::resolve_array_path(payload.as_bytes(), segs)?;
    path::extract_resolved_as_text_ex(resolved, true).map(|s| PgText::new(&s))
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn bytea_op_hash_arrow2(payload: Bytea<'_>, segments: Array<'_, &str>) -> Option<PgText> {
    let mut segs = Vec::with_capacity(segments.len());
    for seg in segments.iter() {
        segs.push(seg?);
    }
    let resolved = path::resolve_array_path(payload.as_bytes(), segs)?;
    path::extract_resolved_as_text(resolved).map(|s| PgText::new(&s))
}

// ============================================================================
// SQL Casts, Operators & Indexing Operator Classes
// ============================================================================

extension_sql!(
    r#"
    -- Casts between omnibuf, bytea, and jsonb
    CREATE CAST (omnibuf AS bytea)
        WITH FUNCTION omnibuf_to_bytea(omnibuf)
        AS ASSIGNMENT;

    CREATE CAST (bytea AS omnibuf)
        WITH FUNCTION bytea_to_omnibuf(bytea);

    CREATE CAST (omnibuf AS jsonb)
        WITH FUNCTION omnibuf_to_json(omnibuf)
        AS ASSIGNMENT;

    CREATE CAST (jsonb AS omnibuf)
        WITH FUNCTION jsonb_to_omnibuf(jsonb)
        AS ASSIGNMENT;

    -- Equality & ordering operators for B-tree/Hash indexes, DISTINCT, GROUP BY, ORDER BY
    CREATE OPERATOR = (
        LEFTARG = omnibuf,
        RIGHTARG = omnibuf,
        FUNCTION = omnibuf_eq,
        COMMUTATOR = =,
        NEGATOR = <>,
        RESTRICT = eqsel,
        JOIN = eqjoinsel,
        HASHES,
        MERGES
    );

    CREATE OPERATOR <> (
        LEFTARG = omnibuf,
        RIGHTARG = omnibuf,
        FUNCTION = omnibuf_ne,
        COMMUTATOR = <>,
        NEGATOR = =,
        RESTRICT = neqsel,
        JOIN = neqjoinsel
    );

    CREATE OPERATOR < (
        LEFTARG = omnibuf,
        RIGHTARG = omnibuf,
        FUNCTION = omnibuf_lt,
        COMMUTATOR = >,
        NEGATOR = >=,
        RESTRICT = scalarltsel,
        JOIN = scalarltjoinsel
    );

    CREATE OPERATOR <= (
        LEFTARG = omnibuf,
        RIGHTARG = omnibuf,
        FUNCTION = omnibuf_le,
        COMMUTATOR = >=,
        NEGATOR = >,
        RESTRICT = scalarlesel,
        JOIN = scalarlejoinsel
    );

    CREATE OPERATOR > (
        LEFTARG = omnibuf,
        RIGHTARG = omnibuf,
        FUNCTION = omnibuf_gt,
        COMMUTATOR = <,
        NEGATOR = <=,
        RESTRICT = scalargtsel,
        JOIN = scalargtjoinsel
    );

    CREATE OPERATOR >= (
        LEFTARG = omnibuf,
        RIGHTARG = omnibuf,
        FUNCTION = omnibuf_ge,
        COMMUTATOR = <=,
        NEGATOR = <,
        RESTRICT = scalargesel,
        JOIN = scalargejoinsel
    );

    CREATE OPERATOR CLASS omnibuf_ops
        DEFAULT FOR TYPE omnibuf USING btree AS
        OPERATOR 1 <,
        OPERATOR 2 <=,
        OPERATOR 3 =,
        OPERATOR 4 >=,
        OPERATOR 5 >,
        FUNCTION 1 omnibuf_cmp(omnibuf, omnibuf);

    CREATE OPERATOR CLASS omnibuf_hash_ops
        DEFAULT FOR TYPE omnibuf USING hash AS
        OPERATOR 1 =,
        FUNCTION 1 omnibuf_hash(omnibuf);

    -- Ergonomic path navigation & zero-decode extraction operators on omnibuf
    CREATE OPERATOR -> (
        LEFTARG = omnibuf,
        RIGHTARG = int4,
        FUNCTION = omnibuf_op_arrow_int
    );

    CREATE OPERATOR -> (
        LEFTARG = omnibuf,
        RIGHTARG = text,
        FUNCTION = omnibuf_op_arrow_text
    );

    CREATE OPERATOR ->> (
        LEFTARG = omnibuf,
        RIGHTARG = int4,
        FUNCTION = omnibuf_op_arrow2_int
    );

    CREATE OPERATOR ->> (
        LEFTARG = omnibuf,
        RIGHTARG = text,
        FUNCTION = omnibuf_op_arrow2_text
    );

    CREATE OPERATOR #>> (
        LEFTARG = omnibuf,
        RIGHTARG = text[],
        FUNCTION = omnibuf_op_hash_arrow2
    );

    -- Matching path operators directly on raw bytea columns
    CREATE OPERATOR -> (
        LEFTARG = bytea,
        RIGHTARG = int4,
        FUNCTION = bytea_op_arrow_int
    );

    CREATE OPERATOR -> (
        LEFTARG = bytea,
        RIGHTARG = text,
        FUNCTION = bytea_op_arrow_text
    );

    CREATE OPERATOR ->> (
        LEFTARG = bytea,
        RIGHTARG = int4,
        FUNCTION = bytea_op_arrow2_int
    );

    CREATE OPERATOR ->> (
        LEFTARG = bytea,
        RIGHTARG = text,
        FUNCTION = bytea_op_arrow2_text
    );

    CREATE OPERATOR #>> (
        LEFTARG = bytea,
        RIGHTARG = text[],
        FUNCTION = bytea_op_hash_arrow2
    );
    "#,
    name = "omnibuf_casts_and_operators",
    requires = [
        "omnibuf_type",
        "omnibuf_fast_extractors",
        omnibuf_to_bytea,
        bytea_to_omnibuf,
        omnibuf_to_json_native,
        jsonb_to_omnibuf,
        omnibuf_eq,
        omnibuf_ne,
        omnibuf_lt,
        omnibuf_le,
        omnibuf_gt,
        omnibuf_ge,
        omnibuf_cmp,
        omnibuf_hash,
        omnibuf_op_hash_arrow2,
        bytea_op_hash_arrow2
    ]
);

// ============================================================================
// PostgreSQL Integration Test Suite (`cargo pgrx test`)
// ============================================================================

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use omnibuf_core::wire::Encoder;
    use omnibuf_core::SchemaMeta;
    use pgrx::prelude::*;
    use pgrx::JsonB;

    use crate::pg_type::OmniBufBuf;

    /// Builds a realistic `PeerUpdate` packet with Field #0 matching `location.city` at `'9.3'`.
    fn build_peer_update(
        asn: u64,
        router: &str,
        rssi: i64,
        active: bool,
        city: &str,
        lat: f64,
        with_field0: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        if with_field0 {
            let mut loc_meta = SchemaMeta {
                type_name: "Location".into(),
                ..Default::default()
            };
            loc_meta.fields.insert(1, "lat".into());
            loc_meta.fields.insert(2, "lon".into());
            loc_meta.fields.insert(3, "city".into());

            let mut root_meta = SchemaMeta {
                type_name: "PeerUpdate".into(),
                ..Default::default()
            };
            root_meta.fields.insert(1, "asn".into());
            root_meta.fields.insert(2, "router_id".into());
            root_meta.fields.insert(3, "active".into());
            root_meta.fields.insert(5, "rssi_dbm".into());
            root_meta.fields.insert(6, "raw_sig".into());
            root_meta.fields.insert(9, "location".into());
            root_meta.children.insert(9, loc_meta);
            root_meta.append_field0(&mut out).unwrap();
        }

        let mut enc = Encoder::from_vec(out);
        enc.write_uint(1, asn);
        enc.write_string(2, router);
        enc.write_bool(3, active);
        enc.write_sint(5, rssi);
        enc.write_bytes(6, &[0xDE, 0xAD, 0xBE, 0xEF]);
        enc.begin_sub_msg(9);
        enc.write_float64(1, lat);
        enc.write_float64(2, 8.6821);
        enc.write_string(3, city);
        enc.end_sub_msg();
        enc.into_vec()
    }

    fn to_pg_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(2 + bytes.len() * 2);
        s.push_str("\\x");
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[pg_test]
    fn test_type_io_and_casts() {
        let pkt = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, true);
        let hex = to_pg_hex(&pkt);

        // Hex input -> omnibuf -> hex output round-trip
        let roundtrip: String =
            Spi::get_one_with_args("SELECT ($1::omnibuf)::text", &[hex.as_str().into()])
                .unwrap()
                .unwrap();
        assert_eq!(roundtrip, hex);

        // Empty omnibuf message
        let empty_hex: String = Spi::get_one("SELECT (''::omnibuf)::text").unwrap().unwrap();
        assert_eq!(empty_hex, "\\x");

        // JSON object direct text input
        let city: String = Spi::get_one(
            r#"SELECT ('{"location":{"city":"FRA"},"asn":64512}'::omnibuf) ->> 'location.city'"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(city, "FRA");

        // jsonb -> omnibuf -> jsonb cast round-trip
        let jb: JsonB = Spi::get_one(
            r#"SELECT ('{"asn":64512,"router":"edge-fra-01","active":true,"rssi":-62}'::jsonb::omnibuf)::jsonb"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(jb.0["asn"], 64512);
        assert_eq!(jb.0["router"], "edge-fra-01");
        assert_eq!(jb.0["active"], true);
        assert_eq!(jb.0["rssi"], -62);

        // bytea <-> omnibuf cast round-trip
        let raw_roundtrip: Vec<u8> = Spi::get_one_with_args(
            "SELECT (($1::bytea)::omnibuf)::bytea",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(raw_roundtrip, pkt);

        // Equality and ordering
        let eq: bool = Spi::get_one_with_args(
            "SELECT ($1::bytea::omnibuf) = ($1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert!(eq);
    }

    #[pg_test]
    fn test_shared_sql_contract_omnibuf_and_bytea() {
        let pkt = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, true);

        // Validate both overloads
        let valid_ob: bool = Spi::get_one_with_args(
            "SELECT omnibuf_valid($1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let valid_ba: bool =
            Spi::get_one_with_args("SELECT omnibuf_valid($1::bytea)", &[pkt.as_slice().into()])
                .unwrap()
                .unwrap();
        assert!(valid_ob);
        assert!(valid_ba);

        // Numeric and named paths on BOTH omnibuf and bytea
        for cast in ["$1::bytea::omnibuf", "$1::bytea"] {
            let asn_num: i64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_uint({cast}, '1')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            let asn_name: i64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_uint({cast}, 'asn')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(asn_num, 64512);
            assert_eq!(asn_name, 64512);

            let rssi: i64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_int({cast}, 'rssi_dbm')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(rssi, -62);

            let active: bool = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_bool({cast}, '3')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert!(active);

            let lat: f64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_float({cast}, '9.1')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert!((lat - 50.1109).abs() < 1e-9);

            let city_num: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_text({cast}, '9.3')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            let city_name: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_text({cast}, 'location.city')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(city_num, "FRA");
            assert_eq!(city_name, "FRA");

            let raw_sig: Vec<u8> = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_bytes({cast}, '6')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(raw_sig, vec![0xDE, 0xAD, 0xBE, 0xEF]);

            let wt_city: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_wire_type({cast}, '9.3')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(wt_city, "string");

            let wt_loc: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_wire_type({cast}, 'location')"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(wt_loc, "submsg");

            let wt_missing: Option<String> = Spi::get_one_with_args(
                &format!("SELECT omnibuf_wire_type({cast}, '99')"),
                &[pkt.as_slice().into()],
            )
            .unwrap();
            assert!(wt_missing.is_none());

            let schema: JsonB = Spi::get_one_with_args(
                &format!("SELECT omnibuf_schema({cast})"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(schema.0["type_name"], "PeerUpdate");
            assert_eq!(schema.0["fields"]["9"], "location");
            assert_eq!(schema.0["children"]["9"]["fields"]["3"], "city");

            let decoded: JsonB = Spi::get_one_with_args(
                &format!("SELECT omnibuf_to_json({cast})"),
                &[pkt.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(decoded.0["location"]["city"], "FRA");
            assert_eq!(decoded.0["asn"], 64512);
        }

        // omnibuf_get_submsg returns raw nested submessage on both overloads
        let sub_ob: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_get_submsg($1::bytea::omnibuf, '9')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let sub_ba: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_get_submsg($1::bytea, '9')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(sub_ob.0, sub_ba);

        let sub_city: String = Spi::get_one_with_args(
            "SELECT omnibuf_get_text($1::bytea, '3')",
            &[sub_ba.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(sub_city, "FRA");
    }

    #[pg_test]
    fn test_without_field0_numeric_fast_path_and_null_schema() {
        let pkt = build_peer_update(64513, "edge-iad-02", -55, false, "IAD", 38.9531, false);

        let schema: Option<JsonB> = Spi::get_one_with_args(
            "SELECT omnibuf_schema($1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap();
        assert!(schema.is_none());

        let city: String = Spi::get_one_with_args(
            "SELECT ($1::bytea::omnibuf) ->> '9.3'",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(city, "IAD");

        let decoded: JsonB = Spi::get_one_with_args(
            "SELECT omnibuf_to_json($1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(decoded.0["field_9"]["field_3"], "IAD");

        // omnibuf_from_json with self_describing = false omits Field #0
        let no_f0_schema: Option<JsonB> = Spi::get_one(
            r#"SELECT omnibuf_schema(omnibuf_from_json('{"city":"SJC"}'::jsonb, false))"#,
        )
        .unwrap();
        assert!(no_f0_schema.is_none());
    }

    #[pg_test]
    fn test_operators_arrow_arrow2_hash_arrow2() {
        let pkt = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, true);

        // Chained -> int and ->> int
        let city_chain_int: String = Spi::get_one_with_args(
            "SELECT (($1::bytea::omnibuf) -> 9) ->> 3",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(city_chain_int, "FRA");

        // Chained -> text and ->> text (preserves child Field #0 metadata!)
        let city_chain_name: String = Spi::get_one_with_args(
            "SELECT (($1::bytea::omnibuf) -> 'location') ->> 'city'",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(city_chain_name, "FRA");

        // Direct ->> dot paths (numeric and named)
        let rssi_text: String = Spi::get_one_with_args(
            "SELECT ($1::bytea::omnibuf) ->> 5",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(rssi_text, "-62");

        // #>> text[] path extraction (numeric and named)
        let city_hash_num: String = Spi::get_one_with_args(
            "SELECT ($1::bytea::omnibuf) #>> '{9,3}'",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let city_hash_name: String = Spi::get_one_with_args(
            "SELECT ($1::bytea::omnibuf) #>> '{location,city}'",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(city_hash_num, "FRA");
        assert_eq!(city_hash_name, "FRA");

        // Non-submsg field with -> returns NULL
        let scalar_arrow: Option<OmniBufBuf> =
            Spi::get_one_with_args("SELECT ($1::bytea::omnibuf) -> 1", &[pkt.as_slice().into()])
                .unwrap();
        assert!(scalar_arrow.is_none());

        // Same operators on raw bytea
        let bytea_city: String =
            Spi::get_one_with_args("SELECT ($1::bytea) #>> '{9,3}'", &[pkt.as_slice().into()])
                .unwrap()
                .unwrap();
        assert_eq!(bytea_city, "FRA");
    }

    #[pg_test]
    fn test_omnibuf_each_srf() {
        let pkt = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, true);

        let count: i64 = Spi::get_one_with_args(
            "SELECT count(*) FROM omnibuf_each($1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(count, 6);

        let loc_row: (i32, String, String, JsonB) = Spi::connect(|client| {
            let tup = client
                .select(
                    "SELECT field_num, name, wire_type, value \
                     FROM omnibuf_each($1::bytea::omnibuf) WHERE field_num = 9",
                    None,
                    &[pkt.as_slice().into()],
                )
                .unwrap()
                .first();
            (
                tup.get_by_name::<i32, _>("field_num").unwrap().unwrap(),
                tup.get_by_name::<String, _>("name").unwrap().unwrap(),
                tup.get_by_name::<String, _>("wire_type").unwrap().unwrap(),
                tup.get_by_name::<JsonB, _>("value").unwrap().unwrap(),
            )
        });
        assert_eq!(loc_row.0, 9);
        assert_eq!(loc_row.1, "location");
        assert_eq!(loc_row.2, "submsg");
        assert_eq!(loc_row.3 .0["city"], "FRA");

        // bytea overload works identically
        let count_ba: i64 = Spi::get_one_with_args(
            "SELECT count(*) FROM omnibuf_each($1::bytea)",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(count_ba, 6);
    }

    #[pg_test]
    fn test_splicing_in_update_and_preserves_unknown_fields() {
        // Include an unknown field #777 alongside standard fields.
        let mut enc = Encoder::from_vec(build_peer_update(
            64512,
            "edge-fra-01",
            -62,
            true,
            "FRA",
            50.1109,
            true,
        ));
        enc.write_string(777, "keep-me-verbatim");
        let pkt = enc.into_vec();

        Spi::run("CREATE TEMP TABLE peers (id int PRIMARY KEY, payload omnibuf NOT NULL)").unwrap();
        Spi::run_with_args(
            "INSERT INTO peers VALUES (1, $1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap();

        // Splice multiple scalar types inside an UPDATE statement.
        Spi::run(
            "UPDATE peers SET payload = \
             omnibuf_splice_clear( \
               omnibuf_splice_float( \
                 omnibuf_splice_bool( \
                   omnibuf_splice_text( \
                     omnibuf_splice_uint( \
                       omnibuf_splice_int(payload, 5, -48), \
                       1, 65001 \
                     ), \
                     2, 'edge-ams-09' \
                   ), \
                   3, false \
                 ), \
                 10, 99.5 \
               ), \
               6 \
             ) \
             WHERE id = 1",
        )
        .unwrap();

        let (asn, router, active, rssi, extra, cleared_sig, unknown_777, city): (
            i64,
            String,
            bool,
            i64,
            f64,
            Option<Vec<u8>>,
            String,
            String,
        ) = Spi::connect(|client| {
            let row = client
                .select(
                    "SELECT \
                        omnibuf_get_uint(payload, 'asn'), \
                        omnibuf_get_text(payload, 'router_id'), \
                        omnibuf_get_bool(payload, 'active'), \
                        omnibuf_get_int(payload, 'rssi_dbm'), \
                        omnibuf_get_float(payload, '10'), \
                        omnibuf_get_bytes(payload, '6'), \
                        omnibuf_get_text(payload, '777'), \
                        payload ->> 'location.city' \
                     FROM peers WHERE id = 1",
                    None,
                    &[],
                )
                .unwrap()
                .first();
            (
                row.get::<i64>(1).unwrap().unwrap(),
                row.get::<String>(2).unwrap().unwrap(),
                row.get::<bool>(3).unwrap().unwrap(),
                row.get::<i64>(4).unwrap().unwrap(),
                row.get::<f64>(5).unwrap().unwrap(),
                row.get::<Vec<u8>>(6).unwrap(),
                row.get::<String>(7).unwrap().unwrap(),
                row.get::<String>(8).unwrap().unwrap(),
            )
        });

        assert_eq!(asn, 65001);
        assert_eq!(router, "edge-ams-09");
        assert!(!active);
        assert_eq!(rssi, -48);
        assert!((extra - 99.5).abs() < 1e-9);
        assert!(cleared_sig.is_none());
        assert_eq!(unknown_777, "keep-me-verbatim");
        assert_eq!(city, "FRA");
    }

    #[pg_test]
    fn test_toasted_large_message_over_16kib() {
        // Build a >24 KiB message with non-compressible pseudo-random bytes so Postgres forces external TOAST.
        let mut big_blob = Vec::with_capacity(24 * 1024);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..(24 * 1024) {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            big_blob.push((x >> 56) as u8);
        }

        let mut enc = Encoder::new(25 * 1024);
        enc.write_uint(1, 777);
        enc.write_bytes(2, &big_blob);
        enc.begin_sub_msg(9);
        enc.write_string(3, "NRT");
        enc.end_sub_msg();
        let pkt = enc.into_vec();
        assert!(pkt.len() > 24 * 1024);

        Spi::run("CREATE TEMP TABLE big_events (id int, payload omnibuf)").unwrap();
        Spi::run("ALTER TABLE big_events ALTER COLUMN payload SET STORAGE EXTERNAL").unwrap();
        Spi::run_with_args(
            "INSERT INTO big_events VALUES (1, $1::bytea::omnibuf)",
            &[pkt.as_slice().into()],
        )
        .unwrap();

        let (city, blob_len, valid): (String, i32, bool) = Spi::connect(|client| {
            let row = client
                .select(
                    "SELECT payload ->> '9.3', octet_length(omnibuf_get_bytes(payload, '2')), omnibuf_valid(payload) \
                     FROM big_events WHERE id = 1",
                    None,
                    &[],
                )
                .unwrap()
                .first();
            (
                row.get::<String>(1).unwrap().unwrap(),
                row.get::<i32>(2).unwrap().unwrap(),
                row.get::<bool>(3).unwrap().unwrap(),
            )
        });
        assert_eq!(city, "NRT");
        assert_eq!(blob_len as usize, big_blob.len());
        assert!(valid);
    }

    #[pg_test]
    fn test_expression_index_and_explain_plan() {
        Spi::run("CREATE TEMP TABLE idx_events (id int PRIMARY KEY, payload omnibuf NOT NULL)")
            .unwrap();

        let cities = [
            "FRA", "IAD", "SJC", "NRT", "SIN", "AMS", "LHR", "SYD", "GRU", "ORD",
        ];
        for i in 0..500 {
            let city = cities[i % cities.len()];
            let pkt = build_peer_update(
                64500 + i as u64,
                "edge-router",
                -50,
                true,
                city,
                50.0,
                false,
            );
            Spi::run_with_args(
                "INSERT INTO idx_events VALUES ($1, $2::bytea::omnibuf)",
                &[(i as i32).into(), pkt.as_slice().into()],
            )
            .unwrap();
        }

        Spi::run("CREATE INDEX idx_events_city ON idx_events ((payload ->> '9.3'))").unwrap();
        Spi::run("ANALYZE idx_events").unwrap();
        Spi::run("SET enable_seqscan = off").unwrap();

        let plan_lines: Vec<String> = Spi::connect(|client| {
            client
                .select(
                    "EXPLAIN SELECT id FROM idx_events WHERE (payload ->> '9.3') = 'FRA'",
                    None,
                    &[],
                )
                .unwrap()
                .map(|row| row.get::<String>(1).unwrap().unwrap())
                .collect()
        });
        let full_plan = plan_lines.join("\n");
        assert!(
            full_plan.contains("Index Scan") || full_plan.contains("Bitmap Index Scan"),
            "expected Postgres to use idx_events_city, got plan:\n{full_plan}"
        );
        assert!(
            full_plan.contains("idx_events_city"),
            "expected idx_events_city in plan:\n{full_plan}"
        );

        let fra_count: i64 =
            Spi::get_one("SELECT count(*) FROM idx_events WHERE (payload ->> '9.3') = 'FRA'")
                .unwrap()
                .unwrap();
        assert_eq!(fra_count, 50);

        Spi::run("RESET enable_seqscan").unwrap();
    }

    #[pg_test]
    fn test_malformed_and_hostile_wire_rejected() {
        let hostile_cases: &[&[u8]] = &[
            // Truncated varint tag (0x00 requires 9 bytes)
            &[0x00, 0x01, 0x02],
            // Invalid Field #0 wire type (Field #0 with WireUint instead of WireSubMsg)
            &[0x01, 0x01],
            // String with invalid UTF-8 bytes (0xFF 0xFE)
            &[0x35, 0x05, 0xFF, 0xFE],
            // Truncated string length claiming 100 bytes with 2 bytes present
            &[0x35, 0xC9, 0x41, 0x42],
            // Bool array with invalid byte 0x02
            &[0x3B, 0x07, 0x02, 0x03, 0x02],
        ];

        for &bad in hostile_cases {
            // omnibuf_valid(bytea) must return false without throwing
            let valid: bool =
                Spi::get_one_with_args("SELECT omnibuf_valid($1::bytea)", &[bad.into()])
                    .unwrap()
                    .unwrap();
            assert!(!valid, "expected omnibuf_valid to reject {bad:02x?}");
        }
    }

    #[pg_test]
    #[should_panic(expected = "invalid omnibuf wire bytes")]
    fn test_omnibuf_in_rejects_corrupt_hex() {
        // Invalid UTF-8 string payload inside WireString field #1
        let _: Option<String> = Spi::get_one("SELECT ('\\x3505fffe'::omnibuf)::text").unwrap();
    }

    #[pg_test]
    #[should_panic(expected = "invalid omnibuf wire bytes")]
    fn test_bytea_cast_rejects_corrupt_bytes() {
        let bad: &[u8] = &[0x00, 0x01, 0x02];
        let _: Option<OmniBufBuf> =
            Spi::get_one_with_args("SELECT ($1::bytea)::omnibuf", &[bad.into()]).unwrap();
    }

    #[pg_test]
    fn test_uint64_above_i64_max_preserved_via_text_and_json() {
        let mut enc = Encoder::new(32);
        enc.write_uint(1, u64::MAX);
        enc.write_fixed32(2, 42);
        enc.write_fixed64(3, 1_000_000_000_000);
        enc.write_sfixed32(4, -7);
        enc.write_sfixed64(5, -9_000_000_000);
        enc.write_float32(6, 1.5);
        let pkt = enc.into_vec();

        // Exact u64::MAX preserved via ->> and omnibuf_to_json
        let max_txt: String = Spi::get_one_with_args(
            "SELECT ($1::bytea::omnibuf) ->> '1'",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(max_txt, u64::MAX.to_string());

        // Fixed/sfixed/float32 variants work through shared typed extractors
        let f32_u: i64 = Spi::get_one_with_args(
            "SELECT omnibuf_get_uint($1::bytea::omnibuf, '2')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let f64_u: i64 = Spi::get_one_with_args(
            "SELECT omnibuf_get_uint($1::bytea::omnibuf, '3')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let sf32: i64 = Spi::get_one_with_args(
            "SELECT omnibuf_get_int($1::bytea::omnibuf, '4')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let sf64: i64 = Spi::get_one_with_args(
            "SELECT omnibuf_get_int($1::bytea::omnibuf, '5')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let flt32: f64 = Spi::get_one_with_args(
            "SELECT omnibuf_get_float($1::bytea::omnibuf, '6')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(f32_u, 42);
        assert_eq!(f64_u, 1_000_000_000_000);
        assert_eq!(sf32, -7);
        assert_eq!(sf64, -9_000_000_000);
        assert!((flt32 - 1.5).abs() < 1e-6);
    }

    #[pg_test]
    #[should_panic(expected = "exceeds PostgreSQL bigint maximum")]
    fn test_uint64_overflow_errors_on_get_uint() {
        let mut enc = Encoder::new(16);
        enc.write_uint(1, u64::MAX);
        let pkt = enc.into_vec();
        let _: Option<i64> = Spi::get_one_with_args(
            "SELECT omnibuf_get_uint($1::bytea::omnibuf, '1')",
            &[pkt.as_slice().into()],
        )
        .unwrap();
    }

    #[pg_test]
    fn test_splice_deduplicates_repeated_tags_and_high_field_numbers() {
        // Construct a packet with duplicate tag #1 and a high field #500.
        let mut enc = Encoder::new(64);
        enc.write_uint(1, 100);
        enc.write_string(2, "keep");
        enc.write_uint(1, 200);
        enc.write_string(500, "old-high");
        let pkt = enc.into_vec();

        // Splicing field #1 deduplicates both occurrences; splicing field #500 updates high field ID.
        let updated: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_splice_text(omnibuf_splice_uint($1::bytea, 1, 300), 500, 'new-high')",
            &[pkt.as_slice().into()],
        )
        .unwrap()
        .unwrap();

        let v1: i64 = Spi::get_one_with_args(
            "SELECT omnibuf_get_uint($1::bytea, '1')",
            &[updated.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let v500: String = Spi::get_one_with_args(
            "SELECT omnibuf_get_text($1::bytea, '500')",
            &[updated.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let each_count: i64 = Spi::get_one_with_args(
            "SELECT count(*) FROM omnibuf_each($1::bytea)",
            &[updated.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(v1, 300);
        assert_eq!(v500, "new-high");
        assert_eq!(each_count, 3);
        // Deduplicated wire output must be shorter than two copies of field #1.
        assert!(updated.len() <= pkt.len());
    }

    #[pg_test]
    fn test_json_arrays_base64_and_from_json_text() {
        let jb: JsonB = Spi::get_one(
            r#"SELECT omnibuf_to_json(
                omnibuf_from_json_text(
                    '{"nums":[1,2,3],"neg":[-1,2],"flt":[1.5,2.5],"flags":[true,false],"tags":["a","b"],"blob":"base64:3q2+7w==","items":[{"k":"v"}]}'
                )
            )"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(jb.0["nums"], serde_json::json!([1, 2, 3]));
        assert_eq!(jb.0["neg"], serde_json::json!([-1, 2]));
        assert_eq!(jb.0["flags"], serde_json::json!([true, false]));
        assert_eq!(jb.0["tags"], serde_json::json!(["a", "b"]));
        assert_eq!(jb.0["blob"], "3q2+7w==");
        assert_eq!(jb.0["items"][0]["k"], "v");

        // Verify base64: literal actually encoded as WireBytes
        let wt: String = Spi::get_one(
            r#"SELECT omnibuf_wire_type(omnibuf_from_json('{"blob":"base64:3q2+7w=="}'::jsonb), 'blob')"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(wt, "bytes");
    }

    #[pg_test]
    fn test_btree_distinct_group_by_and_binary_send() {
        let p1 = build_peer_update(1, "r1", -40, true, "FRA", 50.0, false);
        let p2 = build_peer_update(2, "r2", -41, true, "IAD", 38.0, false);

        Spi::run("CREATE TEMP TABLE dedup_test (payload omnibuf NOT NULL)").unwrap();
        for pkt in [&p1, &p2, &p1] {
            Spi::run_with_args(
                "INSERT INTO dedup_test VALUES ($1::bytea::omnibuf)",
                &[pkt.as_slice().into()],
            )
            .unwrap();
        }
        Spi::run("CREATE INDEX idx_dedup_btree ON dedup_test (payload)").unwrap();

        let distinct_cnt: i64 = Spi::get_one("SELECT count(DISTINCT payload) FROM dedup_test")
            .unwrap()
            .unwrap();
        assert_eq!(distinct_cnt, 2);

        // Verify SEND returns exact raw wire bytes
        let sent: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_send($1::bytea::omnibuf)",
            &[p1.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(sent, p1);
    }

    #[pg_test]
    fn test_fn_extra_cache_dynamic_paths_and_heterogeneous_field0() {
        Spi::run(
            "CREATE TEMP TABLE cache_mix (id int PRIMARY KEY, payload omnibuf NOT NULL, dyn_path text NOT NULL)",
        )
        .unwrap();

        // Build 6 distinct schemas (> F0_SLOTS = 4) including a >1024-byte Field #0 block
        // to exercise multi-slot eviction, dynamic `fn_mcxt` overflow allocation, and NULL fallback.
        let build_schema_row = |city_fnum: u32, city: &str, extra_fields: usize| -> Vec<u8> {
            let mut out = Vec::new();
            let mut loc_meta = SchemaMeta {
                type_name: "Location".into(),
                ..Default::default()
            };
            loc_meta.fields.insert(city_fnum, "city".into());

            let mut root_meta = SchemaMeta {
                type_name: "Event".into(),
                ..Default::default()
            };
            root_meta.fields.insert(1, "asn".into());
            root_meta.fields.insert(9, "location".into());
            for i in 0..extra_fields {
                root_meta
                    .fields
                    .insert(100 + i as u32, format!("extra_schema_field_name_{i:03}"));
            }
            root_meta.children.insert(9, loc_meta);
            root_meta.append_field0(&mut out).unwrap();

            let mut enc = Encoder::from_vec(out);
            enc.write_uint(1, 64500 + u64::from(city_fnum));
            enc.begin_sub_msg(9);
            enc.write_string(city_fnum, city);
            enc.end_sub_msg();
            enc.into_vec()
        };

        let rows: Vec<(i32, Vec<u8>, &str)> = vec![
            (1, build_schema_row(3, "FRA", 0), "location.city"),
            (2, build_schema_row(5, "IAD", 0), "asn"),
            (3, build_schema_row(1, "SJC", 0), "9.1"),
            (4, build_schema_row(7, "NRT", 0), "location.city"),
            (5, build_schema_row(2, "SIN", 0), "1"),
            // >1024-byte Field #0 (40 extra 28-byte field names)
            (6, build_schema_row(4, "BIG", 40), "location.city"),
            // Compact packet with no Field #0 at all
            (
                7,
                build_peer_update(64599, "r-compact", -50, true, "COMP", 1.0, false),
                "9.3",
            ),
            // Repeat earlier schemas to verify ring-buffer re-population & cache hits
            (8, build_schema_row(3, "FRA2", 0), "location.city"),
            (9, build_schema_row(4, "BIG2", 40), "location.city"),
        ];

        for (id, pkt, dpath) in &rows {
            Spi::run_with_args(
                "INSERT INTO cache_mix VALUES ($1, $2::bytea::omnibuf, $3)",
                &[(*id).into(), pkt.as_slice().into(), (*dpath).into()],
            )
            .unwrap();
        }

        // 1) Constant Field #0 named path across heterogeneous schemas (>4 slots + >1KB Field #0 + compact NULL)
        let cities: Vec<(i32, Option<String>)> = Spi::connect(|client| {
            client
                .select(
                    "SELECT id, payload ->> 'location.city' FROM cache_mix ORDER BY id",
                    None,
                    &[],
                )
                .unwrap()
                .map(|r| {
                    (
                        r.get::<i32>(1).unwrap().unwrap(),
                        r.get::<String>(2).unwrap(),
                    )
                })
                .collect()
        });
        assert_eq!(
            cities,
            vec![
                (1, Some("FRA".into())),
                (2, Some("IAD".into())),
                (3, Some("SJC".into())),
                (4, Some("NRT".into())),
                (5, Some("SIN".into())),
                (6, Some("BIG".into())),
                (7, None),
                (8, Some("FRA2".into())),
                (9, Some("BIG2".into())),
            ]
        );

        // 2) Dynamic per-row path column (non-Const arg #1) must never serve stale cached path
        let dyn_vals: Vec<(i32, Option<String>)> = Spi::connect(|client| {
            client
                .select(
                    "SELECT id, payload ->> dyn_path FROM cache_mix ORDER BY id",
                    None,
                    &[],
                )
                .unwrap()
                .map(|r| {
                    (
                        r.get::<i32>(1).unwrap().unwrap(),
                        r.get::<String>(2).unwrap(),
                    )
                })
                .collect()
        });
        assert_eq!(
            dyn_vals,
            vec![
                (1, Some("FRA".into())),
                (2, Some("64505".into())),
                (3, Some("SJC".into())),
                (4, Some("NRT".into())),
                (5, Some("64502".into())),
                (6, Some("BIG".into())),
                (7, Some("COMP".into())),
                (8, Some("FRA2".into())),
                (9, Some("BIG2".into())),
            ]
        );
    }

    #[pg_test]
    fn test_multi_field0_local_override_and_merged_submsg_bail() {
        // Case A: Concatenated packet with second Field #0 remapping `city` from field #3 to #4
        let mut pkt_multi_f0 = build_peer_update(1, "r1", -50, true, "OLD", 1.0, true);
        let mut loc_override = SchemaMeta::default();
        loc_override.fields.insert(3, String::new()); // clear #3
        loc_override.fields.insert(4, "city".into());
        let mut root_override = SchemaMeta::default();
        root_override.children.insert(9, loc_override);
        root_override.append_field0(&mut pkt_multi_f0).unwrap();
        let mut enc = Encoder::from_vec(pkt_multi_f0);
        enc.begin_sub_msg(9);
        enc.write_string(4, "NEW_OVERRIDE");
        enc.end_sub_msg();
        let pkt_multi_f0 = enc.into_vec();

        // Case B: Nested submessage contains its own local Field #0 overriding root `children[9]`
        let mut pkt_local_f0 = Vec::new();
        let mut root_meta = SchemaMeta::default();
        root_meta.fields.insert(9, "location".into());
        let mut root_loc = SchemaMeta::default();
        root_loc.fields.insert(3, "city".into());
        root_meta.children.insert(9, root_loc);
        root_meta.append_field0(&mut pkt_local_f0).unwrap();

        let mut local_sub = Vec::new();
        let mut local_meta = SchemaMeta::default();
        local_meta.fields.insert(3, String::new());
        local_meta.fields.insert(7, "city".into());
        local_meta.append_field0(&mut local_sub).unwrap();
        let mut sub_enc = Encoder::from_vec(local_sub);
        sub_enc.write_string(3, "WRONG");
        sub_enc.write_string(7, "LOCAL_WIN");
        let local_sub = sub_enc.into_vec();

        omnibuf_core::wire::append_tag(&mut pkt_local_f0, 9, omnibuf_core::wire::WIRE_SUB_MSG);
        omnibuf_core::wire::append_varint(&mut pkt_local_f0, local_sub.len() as u64);
        pkt_local_f0.extend_from_slice(&local_sub);

        // Prime cache with a normal row first, then evaluate edge-case rows in the same query!
        let normal = build_peer_update(1, "r1", -50, true, "FRA", 1.0, true);
        Spi::run("CREATE TEMP TABLE edge_f0 (id int PRIMARY KEY, payload omnibuf NOT NULL)")
            .unwrap();
        for (id, pkt) in [(1, &normal), (2, &pkt_multi_f0), (3, &pkt_local_f0)] {
            Spi::run_with_args(
                "INSERT INTO edge_f0 VALUES ($1, $2::bytea::omnibuf)",
                &[id.into(), pkt.as_slice().into()],
            )
            .unwrap();
        }

        let got: Vec<(i32, Option<String>)> = Spi::connect(|client| {
            client
                .select(
                    "SELECT id, payload ->> 'location.city' FROM edge_f0 ORDER BY id",
                    None,
                    &[],
                )
                .unwrap()
                .map(|r| {
                    (
                        r.get::<i32>(1).unwrap().unwrap(),
                        r.get::<String>(2).unwrap(),
                    )
                })
                .collect()
        });
        assert_eq!(
            got,
            vec![
                (1, Some("FRA".into())),
                (2, Some("NEW_OVERRIDE".into())),
                (3, Some("LOCAL_WIN".into())),
            ]
        );
    }

    #[pg_test]
    fn test_bytea_fast_path_rejects_corrupt_wire_cleanly() {
        // Invalid UTF-8 in WireString field #1
        let bad_utf8: &[u8] = &[0x35, 0x05, 0xFF, 0xFE];
        // Invalid Field #0 wire type
        let bad_f0: &[u8] = &[0x01, 0x01];
        // Truncated varint tag
        let bad_trunc: &[u8] = &[0x00, 0x01, 0x02];

        for bad in [bad_utf8, bad_f0, bad_trunc] {
            let txt: Option<String> =
                Spi::get_one_with_args("SELECT ($1::bytea) ->> '1'", &[bad.into()]).unwrap();
            assert!(txt.is_none(), "expected NULL for corrupt bytea {bad:02x?}");

            let get_t: Option<String> =
                Spi::get_one_with_args("SELECT omnibuf_get_text($1::bytea, '1')", &[bad.into()])
                    .unwrap();
            assert!(get_t.is_none(), "expected NULL from omnibuf_get_text");
        }
    }

    #[pg_test]
    fn test_schema_extract_strip_attach_roundtrip() {
        let pkt_f0 = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, true);
        let pkt_compact = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, false);

        // Extract Field #0 from self-describing packet (both omnibuf and bytea overloads)
        let extracted_ob: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_extract_schema($1::bytea::omnibuf)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let extracted_ba: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_extract_schema($1::bytea)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(extracted_ob, extracted_ba);
        assert_eq!(extracted_ob[0], 0x19);

        // Compact packet without Field #0 returns NULL from omnibuf_extract_schema
        let no_schema: Option<Vec<u8>> = Spi::get_one_with_args(
            "SELECT omnibuf_extract_schema($1::bytea::omnibuf)",
            &[pkt_compact.as_slice().into()],
        )
        .unwrap();
        assert!(no_schema.is_none());

        // Strip Field #0 produces exact compact wire bytes
        let stripped_ob: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_strip_schema($1::bytea::omnibuf)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let stripped_ba: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_strip_schema($1::bytea)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(stripped_ob.0, pkt_compact);
        assert_eq!(stripped_ba, pkt_compact);

        // Stripping an already-compact packet returns identical bytes
        let stripped_again: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_strip_schema($1::bytea::omnibuf)",
            &[pkt_compact.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(stripped_again.0, pkt_compact);

        // Attach extracted schema back onto compact packet -> canonical schema || compact bytes
        let mut expected_attached = Vec::with_capacity(extracted_ob.len() + pkt_compact.len());
        expected_attached.extend_from_slice(&extracted_ob);
        expected_attached.extend_from_slice(&pkt_compact);

        let attached: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_attach_schema($1::bytea::omnibuf, $2::bytea)",
            &[
                pkt_compact.as_slice().into(),
                extracted_ob.as_slice().into(),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(attached.0, expected_attached);

        // Decoded JSON and re-extracted schema match original pkt_f0 exactly
        let orig_json: JsonB = Spi::get_one_with_args(
            "SELECT omnibuf_to_json($1::bytea::omnibuf)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let attached_json: JsonB = Spi::get_one_with_args(
            "SELECT omnibuf_to_json($1::bytea::omnibuf)",
            &[attached.0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(attached_json.0, orig_json.0);

        let reextracted: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_extract_schema($1::bytea::omnibuf)",
            &[attached.0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(reextracted, extracted_ob);

        // Attach onto a packet that already has Field #0 replaces existing Field #0 without duplication
        let reattached: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_attach_schema($1::bytea::omnibuf, $2::bytea)",
            &[pkt_f0.as_slice().into(), extracted_ob.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(reattached.0, expected_attached);

        // NULL or empty schema leaves payload unchanged; NULL payload returns NULL
        let unchanged_null: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_attach_schema($1::bytea::omnibuf, NULL)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(unchanged_null.0, pkt_f0);

        let unchanged_empty: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_attach_schema($1::bytea::omnibuf, '\\x'::bytea)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(unchanged_empty.0, pkt_f0);

        let null_payload: Option<OmniBufBuf> = Spi::get_one_with_args(
            "SELECT omnibuf_attach_schema(NULL::omnibuf, $1::bytea)",
            &[extracted_ob.as_slice().into()],
        )
        .unwrap();
        assert!(null_payload.is_none());

        // Multiple top-level Field #0 blocks (including trailing Field #0) extract & strip cleanly
        let mut multi_f0 = pkt_f0.clone();
        let mut extra_meta = SchemaMeta::default();
        extra_meta.fields.insert(99, "extra_tag".into());
        extra_meta.append_field0(&mut multi_f0).unwrap();

        let multi_schema: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_extract_schema($1::bytea::omnibuf)",
            &[multi_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert!(multi_schema.len() > extracted_ob.len());

        let multi_stripped: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_strip_schema($1::bytea::omnibuf)",
            &[multi_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(multi_stripped.0, pkt_compact);
    }

    #[pg_test]
    fn test_external_schema_3arg_extractors_and_to_json() {
        let pkt_f0 = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, true);
        let schema: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_extract_schema($1::bytea::omnibuf)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let compact: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_strip_schema($1::bytea)",
            &[pkt_f0.as_slice().into()],
        )
        .unwrap()
        .unwrap();

        // Test all 8 3-arg functions + 2-arg omnibuf_to_json on BOTH omnibuf and bytea overloads
        for cast in ["$1::bytea::omnibuf", "$1::bytea"] {
            let asn: i64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_uint({cast}, 'asn', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(asn, 64512);

            let rssi: i64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_int({cast}, 'rssi_dbm', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(rssi, -62);

            let lat: f64 = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_float({cast}, 'location.lat', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert!((lat - 50.1109).abs() < 1e-9);

            let active: bool = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_bool({cast}, 'active', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert!(active);

            let city: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_text({cast}, 'location.city', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(city, "FRA");

            let raw_sig: Vec<u8> = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_bytes({cast}, 'raw_sig', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(raw_sig, vec![0xDE, 0xAD, 0xBE, 0xEF]);

            let wt: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_wire_type({cast}, 'location.city', $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(wt, "string");

            let decoded: JsonB = Spi::get_one_with_args(
                &format!("SELECT omnibuf_to_json({cast}, $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(decoded.0["asn"], 64512);
            assert_eq!(decoded.0["location"]["city"], "FRA");
            assert_eq!(decoded.0["rssi_dbm"], -62);

            // NULL schema falls back cleanly to 2-arg / 1-arg behavior
            let city_null_schema: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_text({cast}, '9.3', NULL)"),
                &[compact.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(city_null_schema, "FRA");

            let city_null_schema_f0: String = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_text({cast}, 'location.city', NULL)"),
                &[pkt_f0.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(city_null_schema_f0, "FRA");

            let decoded_null_schema: JsonB = Spi::get_one_with_args(
                &format!("SELECT omnibuf_to_json({cast}, NULL)"),
                &[compact.as_slice().into()],
            )
            .unwrap()
            .unwrap();
            assert_eq!(decoded_null_schema.0["field_9"]["field_3"], "FRA");

            // NULL payload or NULL path returns NULL
            let null_path: Option<String> = Spi::get_one_with_args(
                &format!("SELECT omnibuf_get_text({cast}, NULL, $2::bytea)"),
                &[compact.as_slice().into(), schema.as_slice().into()],
            )
            .unwrap();
            assert!(null_path.is_none());
        }

        // omnibuf_get_submsg 3-arg (omnibuf and bytea)
        let sub_ob: OmniBufBuf = Spi::get_one_with_args(
            "SELECT omnibuf_get_submsg($1::bytea::omnibuf, 'location', $2::bytea)",
            &[compact.as_slice().into(), schema.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        let sub_ba: Vec<u8> = Spi::get_one_with_args(
            "SELECT omnibuf_get_submsg($1::bytea, 'location', $2::bytea)",
            &[compact.as_slice().into(), schema.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(sub_ob.0, sub_ba);
        let sub_city: String = Spi::get_one_with_args(
            "SELECT omnibuf_get_text($1::bytea, '3')",
            &[sub_ba.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(sub_city, "FRA");
    }

    #[pg_test]
    fn test_multi_schema_join_null_fallback_and_inline_override() {
        // Schema 1: location = #9, city = #3
        let mut s1_loc = SchemaMeta::default();
        s1_loc.fields.insert(3, "city".into());
        let mut s1_root = SchemaMeta {
            type_name: "PeerV1".into(),
            ..Default::default()
        };
        s1_root.fields.insert(1, "asn".into());
        s1_root.fields.insert(9, "location".into());
        s1_root.children.insert(9, s1_loc);
        let s1_bytes = s1_root.encode_field0().unwrap();

        // Schema 2: location = #4, city = #7 (completely different field IDs!)
        let mut s2_loc = SchemaMeta::default();
        s2_loc.fields.insert(7, "city".into());
        let mut s2_root = SchemaMeta {
            type_name: "PeerV2".into(),
            ..Default::default()
        };
        s2_root.fields.insert(2, "asn".into());
        s2_root.fields.insert(4, "location".into());
        s2_root.children.insert(4, s2_loc);
        let s2_bytes = s2_root.encode_field0().unwrap();

        // Compact row matching Schema 1
        let mut enc1 = Encoder::new(32);
        enc1.write_uint(1, 64512);
        enc1.begin_sub_msg(9);
        enc1.write_string(3, "FRA");
        enc1.end_sub_msg();
        let row1 = enc1.into_vec();

        // Compact row matching Schema 2
        let mut enc2 = Encoder::new(32);
        enc2.write_uint(2, 65001);
        enc2.begin_sub_msg(4);
        enc2.write_string(7, "NRT");
        enc2.end_sub_msg();
        let row2 = enc2.into_vec();

        // Row 3: uses Schema 1 externally, BUT has inline Field #0 remapping city from #3 to #8!
        let mut row3 = Vec::new();
        let mut inline_loc = SchemaMeta::default();
        inline_loc.fields.insert(3, String::new());
        inline_loc.fields.insert(8, "city".into());
        let mut inline_root = SchemaMeta::default();
        inline_root.children.insert(9, inline_loc);
        inline_root.append_field0(&mut row3).unwrap();
        let mut enc3 = Encoder::from_vec(row3);
        enc3.write_uint(1, 65002);
        enc3.begin_sub_msg(9);
        enc3.write_string(3, "STALE_EXT");
        enc3.write_string(8, "INLINE_WIN");
        enc3.end_sub_msg();
        let row3 = enc3.into_vec();

        // Row 4: self-describing packet with NULL schema_id (LEFT JOIN yields NULL meta)
        let row4 = build_peer_update(65003, "edge-sjc", -40, true, "SJC", 37.36, true);

        Spi::run("CREATE TEMP TABLE test_schemas (id smallint PRIMARY KEY, meta bytea NOT NULL)")
            .unwrap();
        Spi::run_with_args(
            "INSERT INTO test_schemas VALUES (1, $1::bytea), (2, $2::bytea)",
            &[s1_bytes.as_slice().into(), s2_bytes.as_slice().into()],
        )
        .unwrap();

        Spi::run(
            "CREATE TEMP TABLE test_events (id int PRIMARY KEY, schema_id smallint, payload omnibuf NOT NULL)",
        )
        .unwrap();
        for (id, sid, pkt) in [
            (1, Some(1i16), &row1),
            (2, Some(2i16), &row2),
            (3, Some(1i16), &row3),
            (4, None, &row4),
            (5, Some(1i16), &row1),
            (6, Some(2i16), &row2),
        ] {
            Spi::run_with_args(
                "INSERT INTO test_events VALUES ($1, $2, $3::bytea::omnibuf)",
                &[id.into(), sid.into(), pkt.as_slice().into()],
            )
            .unwrap();
        }

        // Single query exercising: multi-schema cache slots, inline Field #0 override bailout,
        // mixed NULL schema fallback without clobbering cache, and cache hits on rows 5 & 6!
        let got: Vec<(i32, Option<String>, Option<i64>)> = Spi::connect(|client| {
            client
                .select(
                    "SELECT e.id, \
                            omnibuf_get_text(e.payload, 'location.city', s.meta), \
                            omnibuf_get_uint(e.payload, 'asn', s.meta) \
                     FROM test_events e \
                     LEFT JOIN test_schemas s ON s.id = e.schema_id \
                     ORDER BY e.id",
                    None,
                    &[],
                )
                .unwrap()
                .map(|r| {
                    (
                        r.get::<i32>(1).unwrap().unwrap(),
                        r.get::<String>(2).unwrap(),
                        r.get::<i64>(3).unwrap(),
                    )
                })
                .collect()
        });
        assert_eq!(
            got,
            vec![
                (1, Some("FRA".into()), Some(64512)),
                (2, Some("NRT".into()), Some(65001)),
                (3, Some("INLINE_WIN".into()), Some(65002)),
                (4, Some("SJC".into()), Some(65003)),
                (5, Some("FRA".into()), Some(64512)),
                (6, Some("NRT".into()), Some(65001)),
            ]
        );

        // Verify omnibuf_to_json(payload, schema) also merges inline Field #0 on top of external schema
        let merged_json: JsonB = Spi::get_one_with_args(
            "SELECT omnibuf_to_json($1::bytea::omnibuf, $2::bytea)",
            &[row3.as_slice().into(), s1_bytes.as_slice().into()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(merged_json.0["asn"], 65002);
        assert_eq!(merged_json.0["location"]["city"], "INLINE_WIN");
    }

    #[pg_test]
    #[should_panic(expected = "external schema must contain only Field #0 blocks")]
    fn test_attach_schema_rejects_non_field0_payload() {
        let compact = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, false);
        let _: Option<OmniBufBuf> = Spi::get_one_with_args(
            "SELECT omnibuf_attach_schema($1::bytea::omnibuf, $1::bytea)",
            &[compact.as_slice().into()],
        )
        .unwrap();
    }

    #[pg_test]
    #[should_panic(expected = "invalid")]
    fn test_get_text_3arg_rejects_corrupt_schema() {
        let compact = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, false);
        let corrupt: &[u8] = &[0x19, 0x09, 0xFF, 0xFF];
        let _: Option<String> = Spi::get_one_with_args(
            "SELECT omnibuf_get_text($1::bytea::omnibuf, 'location.city', $2::bytea)",
            &[compact.as_slice().into(), corrupt.into()],
        )
        .unwrap();
    }

    #[pg_test]
    #[should_panic(expected = "external schema must contain only Field #0 blocks")]
    fn test_to_json_2arg_rejects_non_field0_schema() {
        let compact = build_peer_update(64512, "edge-fra-01", -62, true, "FRA", 50.1109, false);
        let _: Option<JsonB> = Spi::get_one_with_args(
            "SELECT omnibuf_to_json($1::bytea::omnibuf, $1::bytea)",
            &[compact.as_slice().into()],
        )
        .unwrap();
    }
}

/// Required by `cargo pgrx test`.
#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}

    #[must_use]
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        vec![]
    }
}
