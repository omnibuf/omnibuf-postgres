//! Native PostgreSQL `omnibuf` varlena data type, I/O functions, binary protocol
//! (`RECEIVE`/`SEND`), equality/B-tree comparison, and casts.

use core::ffi::CStr;
use core::marker::PhantomData;
use core::ops::Deref;
use std::ffi::CString;
use std::ptr::NonNull;

use omnibuf_core::wire::validate_message;
use pgrx::callconv::{Arg, ArgAbi, BoxRet, FcInfo};
use pgrx::datum::Datum;
use pgrx::nullable::Nullable;
use pgrx::pgrx_sql_entity_graph::metadata::{
    ArgumentError, ReturnsError, ReturnsRef, SqlMappingRef, SqlTranslatable, TypeOrigin,
};
use pgrx::prelude::*;
use pgrx::varlena::{rust_byte_slice_to_bytea, varlena_to_byte_slice};

use crate::json_codec::encode_json_str_to_omnibuf;

/// Fast inline detoast check that avoids FFI/`sigsetjmp` overhead for inline uncompressed
/// 1-byte short and 4-byte varlenas, falling back to `pg_detoast_datum_packed` only for
/// compressed or externally TOASTed datums.
///
/// # Safety
/// `raw` must be a valid non-null pointer to a PostgreSQL varlena datum.
#[inline(always)]
pub(crate) unsafe fn detoast_packed_fast(raw: *mut pg_sys::varlena) -> *mut pg_sys::varlena {
    #[cfg(target_endian = "little")]
    {
        // SAFETY: Any valid PostgreSQL varlena has at least 1 header byte.
        let b0 = unsafe { *raw.cast::<u8>() };
        // On little-endian PostgreSQL:
        // - 1B external TOAST pointer: `b0 == 0x01`
        // - 4B compressed: `(b0 & 0x03) == 0x02`
        // Both 1B short inline (`(b0 & 0x01) == 1 && b0 != 0x01`) and 4B uncompressed
        // (`(b0 & 0x03) == 0x00`) are already unpacked in place.
        if b0 == 0x01 || (b0 & 0x03) == 0x02 {
            unsafe { detoast_packed_cold(raw) }
        } else {
            raw
        }
    }
    #[cfg(target_endian = "big")]
    {
        if unsafe { pg_sys::VARATT_IS_COMPRESSED!(raw) || pg_sys::VARATT_IS_EXTERNAL!(raw) } {
            unsafe { detoast_packed_cold(raw) }
        } else {
            raw
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn detoast_packed_cold(raw: *mut pg_sys::varlena) -> *mut pg_sys::varlena {
    unsafe { pg_sys::pg_detoast_datum_packed(raw) }
}

/// Zero-copy borrowed reference to a detoasted `omnibuf` PostgreSQL varlena datum.
///
/// Mirrors `pgrx::datum::Bytea<'fcx>`: inline values are borrowed directly with zero
/// heap allocation, and compressed or externally TOASTed values are transparently
/// detoasted into PostgreSQL's per-call memory context.
pub struct OmniBuf<'fcx> {
    ptr: NonNull<pg_sys::varlena>,
    _lifetime: PhantomData<&'fcx ()>,
}

impl<'fcx> OmniBuf<'fcx> {
    /// Returns the raw validated OmniBuf v1 wire bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self
    }

    /// Returns the byte length of the wire payload (excluding the PostgreSQL varlena header).
    #[inline]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Returns `true` if the wire payload is empty (0 bytes, representing an empty message).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Allocates a new PostgreSQL varlena datum in `CurrentMemoryContext` from validated bytes.
    #[inline]
    pub fn from_validated_slice(bytes: &[u8]) -> OmniBuf<'static> {
        let pg_box = rust_byte_slice_to_bytea(bytes);
        let raw = pg_box.into_pg().cast::<pg_sys::varlena>();
        let ptr = NonNull::new(raw).expect("cstring_to_text_with_len returned null");
        OmniBuf {
            ptr,
            _lifetime: PhantomData,
        }
    }
}

impl Deref for OmniBuf<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // SAFETY: `self.ptr` is an uncompressed, detoasted PostgreSQL varlena valid for `'fcx`.
        unsafe { varlena_to_byte_slice(self.ptr.as_ptr()) }
    }
}

impl AsRef<[u8]> for OmniBuf<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self
    }
}

// SAFETY: `omnibuf` has the exact same varlena ABI as PostgreSQL `bytea`.
unsafe impl<'fcx> ArgAbi<'fcx> for OmniBuf<'fcx> {
    unsafe fn unbox_arg_unchecked(arg: Arg<'_, 'fcx>) -> Self {
        unsafe {
            let datum: pg_sys::Datum = arg
                .unbox_arg_using_from_datum::<pg_sys::Datum>()
                .expect("omnibuf argument must not be null");
            let varlena = detoast_packed_fast(datum.cast_mut_ptr());
            let ptr = NonNull::new(varlena).expect("pg_detoast_datum_packed returned null");
            OmniBuf {
                ptr,
                _lifetime: PhantomData,
            }
        }
    }

    unsafe fn unbox_nullable_arg(arg: Arg<'_, 'fcx>) -> Nullable<Self> {
        if arg.is_null() {
            Nullable::Null
        } else {
            Nullable::Valid(unsafe { Self::unbox_arg_unchecked(arg) })
        }
    }
}

// SAFETY: `self.ptr` is a valid PostgreSQL varlena pointer.
unsafe impl BoxRet for OmniBuf<'_> {
    unsafe fn box_into<'fcx>(self, fcinfo: &mut FcInfo<'fcx>) -> Datum<'fcx> {
        unsafe { fcinfo.return_raw_datum(pg_sys::Datum::from(self.ptr.as_ptr())) }
    }
}

/// Owned `omnibuf` byte buffer, supporting `FromDatum`, `IntoDatum`, and `BoxRet`.
///
/// Used as a return type for functions constructing new `omnibuf` values and for SPI queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniBufBuf(pub Vec<u8>);

impl OmniBufBuf {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl FromDatum for OmniBufBuf {
    unsafe fn from_polymorphic_datum(
        datum: pg_sys::Datum,
        is_null: bool,
        _typoid: pg_sys::Oid,
    ) -> Option<Self> {
        if is_null {
            return None;
        }
        unsafe {
            let raw = datum.cast_mut_ptr::<pg_sys::varlena>();
            let detoasted = detoast_packed_fast(raw);
            let slice = varlena_to_byte_slice(detoasted);
            let owned = slice.to_vec();
            if detoasted != raw {
                pg_sys::pfree(detoasted.cast());
            }
            Some(OmniBufBuf(owned))
        }
    }
}

impl IntoDatum for OmniBufBuf {
    fn into_datum(self) -> Option<pg_sys::Datum> {
        let pg_box = rust_byte_slice_to_bytea(&self.0);
        Some(pg_sys::Datum::from(pg_box.into_pg()))
    }

    fn type_oid() -> pg_sys::Oid {
        pgrx::regtypein("omnibuf")
    }
}

// SAFETY: Allocates a PostgreSQL varlena in `CurrentMemoryContext` and returns its Datum.
unsafe impl BoxRet for OmniBufBuf {
    unsafe fn box_into<'fcx>(self, fcinfo: &mut FcInfo<'fcx>) -> Datum<'fcx> {
        let pg_box = rust_byte_slice_to_bytea(&self.0);
        unsafe { fcinfo.return_raw_datum(pg_sys::Datum::from(pg_box.into_pg())) }
    }
}

// SAFETY: `OmniBufBuf` maps directly to the `omnibuf` SQL type created by `omnibuf_type`.
unsafe impl SqlTranslatable for OmniBufBuf {
    const TYPE_IDENT: &'static str = concat!(module_path!(), "::OmniBufBuf");
    const TYPE_ORIGIN: TypeOrigin = TypeOrigin::ThisExtension;
    const ARGUMENT_SQL: Result<SqlMappingRef, ArgumentError> =
        Ok(SqlMappingRef::literal("omnibuf"));
    const RETURN_SQL: Result<ReturnsRef, ReturnsError> =
        Ok(ReturnsRef::One(SqlMappingRef::literal("omnibuf")));
}

// SAFETY: `OmniBuf<'_>` maps to the exact same `omnibuf` SQL type created by `omnibuf_type`.
unsafe impl SqlTranslatable for OmniBuf<'_> {
    const TYPE_IDENT: &'static str = <OmniBufBuf as SqlTranslatable>::TYPE_IDENT;
    const TYPE_ORIGIN: TypeOrigin = TypeOrigin::ThisExtension;
    const ARGUMENT_SQL: Result<SqlMappingRef, ArgumentError> =
        Ok(SqlMappingRef::literal("omnibuf"));
    const RETURN_SQL: Result<ReturnsRef, ReturnsError> =
        Ok(ReturnsRef::One(SqlMappingRef::literal("omnibuf")));
}

/// Shell-type wrapper used solely by `omnibuf_in`, `omnibuf_out`, `omnibuf_recv`, and
/// `omnibuf_send` so PostgreSQL's bootstrap `CREATE TYPE omnibuf` definition does not
/// create a dependency cycle in the pgrx SQL entity graph.
pub struct ShellOmniBuf(pub Vec<u8>);

impl ShellOmniBuf {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

// SAFETY: Same varlena binary representation as `OmniBuf`.
unsafe impl<'fcx> ArgAbi<'fcx> for ShellOmniBuf {
    unsafe fn unbox_arg_unchecked(arg: Arg<'_, 'fcx>) -> Self {
        unsafe {
            let datum: pg_sys::Datum = arg
                .unbox_arg_using_from_datum::<pg_sys::Datum>()
                .expect("omnibuf argument must not be null");
            let raw = datum.cast_mut_ptr::<pg_sys::varlena>();
            let detoasted = detoast_packed_fast(raw);
            let bytes = varlena_to_byte_slice(detoasted).to_vec();
            if detoasted != raw {
                pg_sys::pfree(detoasted.cast());
            }
            ShellOmniBuf(bytes)
        }
    }

    unsafe fn unbox_nullable_arg(arg: Arg<'_, 'fcx>) -> Nullable<Self> {
        if arg.is_null() {
            Nullable::Null
        } else {
            Nullable::Valid(unsafe { Self::unbox_arg_unchecked(arg) })
        }
    }
}

// SAFETY: Allocates a PostgreSQL varlena in `CurrentMemoryContext`.
unsafe impl BoxRet for ShellOmniBuf {
    unsafe fn box_into<'fcx>(self, fcinfo: &mut FcInfo<'fcx>) -> Datum<'fcx> {
        let pg_box = rust_byte_slice_to_bytea(&self.0);
        unsafe { fcinfo.return_raw_datum(pg_sys::Datum::from(pg_box.into_pg())) }
    }
}

// SAFETY: Marked External so `omnibuf_in/out/recv/send` can be created against the shell type
// before `CREATE TYPE omnibuf (INPUT = ...)` completes.
unsafe impl SqlTranslatable for ShellOmniBuf {
    const TYPE_IDENT: &'static str = "omnibuf";
    const TYPE_ORIGIN: TypeOrigin = TypeOrigin::External;
    const ARGUMENT_SQL: Result<SqlMappingRef, ArgumentError> =
        Ok(SqlMappingRef::literal("omnibuf"));
    const RETURN_SQL: Result<ReturnsRef, ReturnsError> =
        Ok(ReturnsRef::One(SqlMappingRef::literal("omnibuf")));
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd number of hex digits".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = decode_hex_nibble(bytes[i])
            .ok_or_else(|| format!("invalid hex digit '{}' at offset {i}", bytes[i] as char))?;
        let lo = decode_hex_nibble(bytes[i + 1]).ok_or_else(|| {
            format!(
                "invalid hex digit '{}' at offset {}",
                bytes[i + 1] as char,
                i + 1
            )
        })?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("\\x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Parses text input for `omnibuf`: accepts `\x<hex>` wire bytes, a JSON object `{...}`
/// (encoded with Field #0 enabled), or an empty string (empty OmniBuf message).
#[pg_extern(immutable, strict, parallel_safe, requires = ["omnibuf_shell_type"])]
pub fn omnibuf_in(input: &CStr) -> ShellOmniBuf {
    let text = input
        .to_str()
        .unwrap_or_else(|e| pgrx::error!("invalid UTF-8 in omnibuf input: {e}"))
        .trim();

    if text.is_empty() {
        return ShellOmniBuf(Vec::new());
    }

    if let Some(hex_body) = text
        .strip_prefix("\\x")
        .or_else(|| text.strip_prefix("\\X"))
    {
        let bytes = decode_hex(hex_body)
            .unwrap_or_else(|e| pgrx::error!("invalid hex syntax for type omnibuf: {e}"));
        if let Err(e) = validate_message(&bytes, 0) {
            pgrx::error!("invalid omnibuf wire bytes: {e}");
        }
        return ShellOmniBuf(bytes);
    }

    if text.starts_with('{') {
        let bytes = encode_json_str_to_omnibuf(text, true)
            .unwrap_or_else(|e| pgrx::error!("invalid JSON input for type omnibuf: {e}"));
        return ShellOmniBuf(bytes);
    }

    pgrx::error!(
        "invalid input syntax for type omnibuf: expected hex (\\x...) or JSON object ({{...}})"
    );
}

/// Formats `omnibuf` as PostgreSQL hex (`\x...`) for lossless text round-tripping.
#[pg_extern(immutable, strict, parallel_safe, requires = ["omnibuf_shell_type"])]
pub fn omnibuf_out(val: ShellOmniBuf) -> CString {
    let hex = encode_hex(val.as_bytes());
    CString::new(hex).expect("hex output never contains NUL bytes")
}

/// Binary protocol receive handler (`RECEIVE`), validating incoming OmniBuf v1 wire bytes.
#[pg_extern(immutable, strict, parallel_safe, requires = ["omnibuf_shell_type"])]
pub fn omnibuf_recv(buf: pgrx::Internal) -> ShellOmniBuf {
    let buf_ptr: pg_sys::StringInfo = buf
        .unwrap()
        .expect("omnibuf_recv internal buffer must not be null")
        .cast_mut_ptr();
    let remaining = unsafe { (*buf_ptr).len - (*buf_ptr).cursor };
    if remaining < 0 {
        pgrx::error!("corrupt binary receive buffer for type omnibuf");
    }
    let bytes = if remaining == 0 {
        Vec::new()
    } else {
        let raw_ptr = unsafe { pg_sys::pq_getmsgbytes(buf_ptr, remaining) };
        unsafe { core::slice::from_raw_parts(raw_ptr.cast::<u8>(), remaining as usize) }.to_vec()
    };
    if let Err(e) = validate_message(&bytes, 0) {
        pgrx::error!("invalid omnibuf wire bytes in binary receive: {e}");
    }
    ShellOmniBuf(bytes)
}

/// Binary protocol send handler (`SEND`), returning raw validated OmniBuf wire bytes.
#[pg_extern(immutable, strict, parallel_safe, requires = ["omnibuf_shell_type"])]
pub fn omnibuf_send(val: ShellOmniBuf) -> Vec<u8> {
    val.0
}

// ============================================================================
// Equality, Ordering & B-Tree Support
// ============================================================================

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_eq(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> bool {
    lhs.as_bytes() == rhs.as_bytes()
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_ne(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> bool {
    lhs.as_bytes() != rhs.as_bytes()
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_lt(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> bool {
    lhs.as_bytes() < rhs.as_bytes()
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_le(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> bool {
    lhs.as_bytes() <= rhs.as_bytes()
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_gt(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> bool {
    lhs.as_bytes() > rhs.as_bytes()
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_ge(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> bool {
    lhs.as_bytes() >= rhs.as_bytes()
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_cmp(lhs: OmniBuf<'_>, rhs: OmniBuf<'_>) -> i32 {
    match lhs.as_bytes().cmp(rhs.as_bytes()) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_hash(val: OmniBuf<'_>) -> i32 {
    // SAFETY: `hash_any` hashes an arbitrary byte buffer and returns a 32-bit Datum.
    unsafe {
        let bytes = val.as_bytes();
        let datum = pg_sys::hash_any(bytes.as_ptr(), bytes.len() as i32);
        datum.value() as i32
    }
}

// ============================================================================
// Cast Helper Functions
// ============================================================================

/// Casts raw `bytea` into `omnibuf` after full OmniBuf v1 structural + UTF-8 + Field #0 validation.
#[pg_extern(immutable, strict, parallel_safe)]
pub fn bytea_to_omnibuf(raw: Bytea<'_>) -> OmniBuf<'static> {
    let bytes = raw.as_bytes();
    if let Err(e) = validate_message(bytes, 0) {
        pgrx::error!("invalid omnibuf wire bytes: {e}");
    }
    OmniBuf::from_validated_slice(bytes)
}

/// Casts `omnibuf` to raw `bytea` without copying or decoding fields.
#[pg_extern(immutable, strict, parallel_safe)]
pub fn omnibuf_to_bytea(val: OmniBuf<'_>) -> Vec<u8> {
    val.as_bytes().to_vec()
}

/// Casts `jsonb` into `omnibuf` with Field #0 self-describing metadata enabled.
#[pg_extern(immutable, strict, parallel_safe)]
pub fn jsonb_to_omnibuf(val: pgrx::JsonB) -> OmniBufBuf {
    let bytes = crate::json_codec::encode_json_value_to_omnibuf(&val.0, true)
        .unwrap_or_else(|e| pgrx::error!("cannot convert jsonb to omnibuf: {e}"));
    OmniBufBuf(bytes)
}

extension_sql!(
    r#"
    CREATE TYPE omnibuf;
    "#,
    name = "omnibuf_shell_type",
    bootstrap
);

extension_sql!(
    r#"
    CREATE TYPE omnibuf (
        INPUT = omnibuf_in,
        OUTPUT = omnibuf_out,
        RECEIVE = omnibuf_recv,
        SEND = omnibuf_send,
        INTERNALLENGTH = VARIABLE,
        ALIGNMENT = int4,
        STORAGE = extended
    );
    "#,
    name = "omnibuf_type",
    creates = [Type(OmniBufBuf)],
    requires = [
        "omnibuf_shell_type",
        omnibuf_in,
        omnibuf_out,
        omnibuf_recv,
        omnibuf_send
    ]
);
