//! Ultra-fast PostgreSQL V1 calling-convention entrypoints with per-query `fn_extra` caching.
//!
//! Eliminates per-row `pgrx` FFI overhead (`MemoryContextSwitchTo`, `pg_detoast_datum_packed`,
//! and `cstring_to_text_with_len` `sigsetjmp` wrappers) on the common inline-varlena path while
//! preserving exact PostgreSQL memory-context lifetime, TOAST safety, and OmniBuf wire semantics.

use core::ffi::c_void;
use core::ptr;

use omnibuf_core::wire::{
    decode_varint, decode_zigzag, validate_utf8, MAX_FIELD_NUMBER, WIRE_BOOL_FALSE, WIRE_BOOL_TRUE,
    WIRE_BYTES, WIRE_FIXED32, WIRE_FIXED64, WIRE_FLOAT32, WIRE_FLOAT64, WIRE_SFIXED32,
    WIRE_SFIXED64, WIRE_SINT, WIRE_STRING, WIRE_UINT,
};
use omnibuf_core::{read_field0_schema_meta, validate_field0};
use pgrx::prelude::*;

use crate::path::{
    self, bytes_eq_fast, format_i64_stack, format_u64_stack, parse_numeric_dot_path_bytes,
    read_leading_field0, resolve_segments_from_field0, resolve_segments_from_schema_meta,
    walk_and_locate_trusted, walk_and_locate_untrusted, walk_to_submsg_trusted,
    walk_to_submsg_untrusted, wire_type_name, LocatedField, WalkBail,
};
use crate::schema::validate_and_inspect_external_schema;

#[cfg_attr(target_os = "windows", link(name = "postgres"))]
unsafe extern "C-unwind" {
    #[link_name = "palloc"]
    fn raw_palloc(size: usize) -> *mut c_void;
    #[link_name = "pfree"]
    fn raw_pfree(pointer: *mut c_void);
}

// ============================================================================
// Per-Query `fn_extra` POD Cache (Allocated in `flinfo->fn_mcxt`)
// ============================================================================

const MAX_CACHED_PATH_BYTES: usize = 128;
const MAX_CACHED_DEPTH: usize = 16;
const F0_SLOTS: usize = 4;
const F0_INLINE_CAP: usize = 512;

const CACHE_NUMERIC: u8 = 1;
const CACHE_FIELD0: u8 = 2;
const CACHE_EXT_SCHEMA: u8 = 3;
const CACHE_EXT_NUMERIC: u8 = 4;

#[repr(C)]
struct Field0Slot {
    f0_len: u32,
    f0_ext_cap: u32,
    depth: u8,
    _pad: [u8; 7],
    f0_ext: *mut u8,
    nums: [u32; MAX_CACHED_DEPTH],
    f0_inline: [u8; F0_INLINE_CAP],
}

impl Field0Slot {
    #[inline(always)]
    unsafe fn f0_slice(&self) -> &[u8] {
        let len = self.f0_len as usize;
        let ptr = if len <= F0_INLINE_CAP {
            self.f0_inline.as_ptr()
        } else {
            self.f0_ext as *const u8
        };
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }

    #[cold]
    #[inline(never)]
    unsafe fn store(
        &mut self,
        fn_mcxt: pg_sys::MemoryContext,
        f0_body: &[u8],
        nums: &[u32; MAX_CACHED_DEPTH],
        depth: usize,
    ) -> bool {
        let len = f0_body.len();
        if len > u32::MAX as usize {
            return false;
        }
        if len <= F0_INLINE_CAP {
            unsafe {
                ptr::copy_nonoverlapping(f0_body.as_ptr(), self.f0_inline.as_mut_ptr(), len);
            }
        } else {
            if self.f0_ext.is_null() || (self.f0_ext_cap as usize) < len {
                let buf = unsafe { pg_sys::MemoryContextAlloc(fn_mcxt, len) }.cast::<u8>();
                if buf.is_null() {
                    return false;
                }
                self.f0_ext = buf;
                self.f0_ext_cap = len as u32;
            }
            unsafe {
                ptr::copy_nonoverlapping(f0_body.as_ptr(), self.f0_ext, len);
            }
        }
        self.f0_len = len as u32;
        self.depth = depth as u8;
        self.nums[..depth].copy_from_slice(&nums[..depth]);
        true
    }
}

/// Query-scoped POD cache stored in `fcinfo->flinfo->fn_extra` and backed by `flinfo->fn_mcxt`.
/// Contains zero Rust heap pointers so PostgreSQL reclaims all memory automatically on query end
/// or error unwind without requiring a destructor or `MemoryContextCallback`.
#[repr(C)]
struct PathQueryCache {
    kind: u8,
    depth: u8,
    path_len: u16,
    f0_count: u8,
    f0_next: u8,
    path_is_const: u8,
    schema_is_const: u8,
    nums: [u32; MAX_CACHED_DEPTH],
    path_bytes: [u8; MAX_CACHED_PATH_BYTES],
    slots: [Field0Slot; F0_SLOTS],
}

impl PathQueryCache {
    #[inline(always)]
    fn path_slice(&self) -> &[u8] {
        // SAFETY: `path_len` is always stored <= `MAX_CACHED_PATH_BYTES`.
        unsafe { self.path_bytes.get_unchecked(..usize::from(self.path_len)) }
    }

    #[inline(always)]
    fn nums_slice(&self) -> &[u32] {
        // SAFETY: `depth` is always stored <= `MAX_CACHED_DEPTH`.
        unsafe { self.nums.get_unchecked(..usize::from(self.depth)) }
    }
}

/// Checks whether argument `arg_idx` in `flinfo->fn_expr` is a compile-time SQL `Const`
/// literal (for example `'9.3'`, `'location.city'`, or a constant schema `bytea`), allowing
/// subsequent rows in the same query to skip unpacking and comparing that argument entirely.
#[cold]
#[inline(never)]
unsafe fn is_arg_const(flinfo: *mut pg_sys::FmgrInfo, arg_idx: usize) -> bool {
    let expr = unsafe { (*flinfo).fn_expr };
    if expr.is_null() {
        return false;
    }
    let tag = unsafe { (*expr).type_ };
    let args: *mut pg_sys::List = if tag == pg_sys::NodeTag::T_OpExpr {
        unsafe { (*expr.cast::<pg_sys::OpExpr>()).args }
    } else if tag == pg_sys::NodeTag::T_FuncExpr {
        unsafe { (*expr.cast::<pg_sys::FuncExpr>()).args }
    } else {
        return false;
    };
    if args.is_null() || unsafe { (*args).length <= arg_idx as i32 } {
        return false;
    }
    let arg = unsafe {
        (*(*args).elements.add(arg_idx))
            .ptr_value
            .cast::<pg_sys::Node>()
    };
    !arg.is_null() && unsafe { (*arg).type_ == pg_sys::NodeTag::T_Const }
}

// ============================================================================
// Low-Level PostgreSQL Varlena & Return Helpers (Plain Old Frame)
// ============================================================================

#[inline(always)]
unsafe fn arg_datum(fcinfo: pg_sys::FunctionCallInfo, idx: usize) -> pg_sys::Datum {
    unsafe {
        let args_ptr: *const pg_sys::NullableDatum = ptr::addr_of!((*fcinfo).args).cast();
        (*args_ptr.add(idx)).value
    }
}

#[inline(always)]
unsafe fn arg_is_null(fcinfo: pg_sys::FunctionCallInfo, idx: usize) -> bool {
    unsafe {
        let args_ptr: *const pg_sys::NullableDatum = ptr::addr_of!((*fcinfo).args).cast();
        (*args_ptr.add(idx)).isnull
    }
}

#[inline(always)]
unsafe fn return_null(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        (*fcinfo).isnull = true;
    }
    pg_sys::Datum::null()
}

#[inline(always)]
unsafe fn return_datum(fcinfo: pg_sys::FunctionCallInfo, datum: pg_sys::Datum) -> pg_sys::Datum {
    unsafe {
        (*fcinfo).isnull = false;
    }
    datum
}

/// Borrows a PostgreSQL varlena argument directly from tuple memory with ZERO FFI calls when
/// inline (1B short or 4B uncompressed), falling back to `pg_detoast_datum_packed` only when
/// compressed or externally TOASTed. Returns `(slice, detoasted_ptr, raw_ptr)`.
#[inline(always)]
unsafe fn unpack_varlena<'a>(
    datum: pg_sys::Datum,
) -> (&'a [u8], *mut pg_sys::varlena, *mut pg_sys::varlena) {
    let raw = datum.cast_mut_ptr::<pg_sys::varlena>();
    #[cfg(target_endian = "little")]
    unsafe {
        let b0 = *raw.cast::<u8>();
        if (b0 & 0x01) != 0 {
            if b0 != 0x01 {
                let len = usize::from(b0 >> 1) - 1;
                let data = raw.cast::<u8>().add(1);
                return (core::slice::from_raw_parts(data, len), raw, raw);
            }
        } else if (b0 & 0x02) == 0 {
            let hdr = ptr::read_unaligned(raw.cast::<u32>());
            let len = ((hdr >> 2) as usize) - 4;
            let data = raw.cast::<u8>().add(4);
            return (core::slice::from_raw_parts(data, len), raw, raw);
        }
        detoast_and_slice_cold(raw)
    }
    #[cfg(target_endian = "big")]
    unsafe {
        let detoasted = crate::pg_type::detoast_packed_fast(raw);
        let slice = pgrx::varlena::varlena_to_byte_slice(detoasted);
        (slice, detoasted, raw)
    }
}

#[cold]
#[inline(never)]
unsafe fn detoast_and_slice_cold<'a>(
    raw: *mut pg_sys::varlena,
) -> (&'a [u8], *mut pg_sys::varlena, *mut pg_sys::varlena) {
    unsafe {
        let detoasted = pg_sys::pg_detoast_datum_packed(raw);
        let slice = pgrx::varlena::varlena_to_byte_slice(detoasted);
        (slice, detoasted, raw)
    }
}

#[inline(always)]
unsafe fn free_if_detoasted(detoasted: *mut pg_sys::varlena, raw: *mut pg_sys::varlena) {
    if detoasted != raw {
        unsafe { free_detoasted_cold(detoasted) };
    }
}

#[cold]
#[inline(never)]
unsafe fn free_detoasted_cold(detoasted: *mut pg_sys::varlena) {
    unsafe {
        raw_pfree(detoasted.cast());
    }
}

/// Allocates a 4-byte-header PostgreSQL `text`/`bytea`/`omnibuf` varlena in `CurrentMemoryContext`
/// without `sigsetjmp` overhead or `memcpy` calls for short payloads (`<= 16` bytes).
///
/// # Safety
/// Must ONLY be called from a Plain Old Frame (zero Rust `Drop` objects alive on the stack)
/// on the PostgreSQL backend thread, because `palloc` may `siglongjmp` on out-of-memory.
#[inline(always)]
unsafe fn alloc_pg_varlena_pof(bytes: &[u8]) -> pg_sys::Datum {
    let n = bytes.len();
    let total = n + 4;
    unsafe {
        let ptr = raw_palloc(total).cast::<u8>();
        #[cfg(target_endian = "little")]
        ptr::write_unaligned(ptr.cast::<u32>(), (total as u32) << 2);
        #[cfg(target_endian = "big")]
        ptr::write_unaligned(ptr.cast::<u32>(), (total as u32) & 0x3FFF_FFFF);

        let dst = ptr.add(4);
        let src = bytes.as_ptr();
        if n <= 16 {
            if n >= 8 {
                let lo = ptr::read_unaligned(src.cast::<u64>());
                let hi = ptr::read_unaligned(src.add(n - 8).cast::<u64>());
                ptr::write_unaligned(dst.cast::<u64>(), lo);
                ptr::write_unaligned(dst.add(n - 8).cast::<u64>(), hi);
            } else if n >= 4 {
                let lo = ptr::read_unaligned(src.cast::<u32>());
                let hi = ptr::read_unaligned(src.add(n - 4).cast::<u32>());
                ptr::write_unaligned(dst.cast::<u32>(), lo);
                ptr::write_unaligned(dst.add(n - 4).cast::<u32>(), hi);
            } else if n > 0 {
                *dst = *src;
                *dst.add(n >> 1) = *src.add(n >> 1);
                *dst.add(n - 1) = *src.add(n - 1);
            }
        } else {
            ptr::copy_nonoverlapping(src, dst, n);
        }
        pg_sys::Datum::from(ptr)
    }
}

#[cold]
#[inline(never)]
unsafe fn alloc_pg_varlena_guarded(bytes: &[u8]) -> pg_sys::Datum {
    unsafe {
        let v = pg_sys::cstring_to_text_with_len(bytes.as_ptr().cast(), bytes.len() as i32);
        pg_sys::Datum::from(v)
    }
}

#[cold]
#[inline(never)]
fn report_u64_overflow(u: u64) -> ! {
    unsafe {
        pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            pgrx::error!(
                "omnibuf uint64 value {u} exceeds PostgreSQL bigint maximum ({})",
                i64::MAX
            );
        })
    }
}

// ============================================================================
// Cached Path Resolution Engine
// ============================================================================

#[inline(always)]
fn walk_locate<'a, const TRUSTED: bool, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    start_pos: usize,
    nums: &[u32],
) -> Result<Option<LocatedField<'a>>, WalkBail> {
    if TRUSTED {
        walk_and_locate_trusted::<BAIL_ON_F0>(packet, start_pos, nums)
    } else {
        walk_and_locate_untrusted::<BAIL_ON_F0>(packet, start_pos, nums)
    }
}

#[inline(always)]
fn walk_submsg<'a, const TRUSTED: bool, const BAIL_ON_F0: bool>(
    packet: &'a [u8],
    start_pos: usize,
    nums: &[u32],
) -> Result<Option<&'a [u8]>, WalkBail> {
    if TRUSTED {
        walk_to_submsg_trusted::<BAIL_ON_F0>(packet, start_pos, nums)
    } else {
        walk_to_submsg_untrusted::<BAIL_ON_F0>(packet, start_pos, nums)
    }
}

enum FastLocate<'a> {
    Found(LocatedField<'a>),
    NotFound,
    Fallback,
}

#[inline(always)]
unsafe fn fast_locate_cached<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
    path_bytes: &[u8],
) -> FastLocate<'a> {
    if packet.is_empty() || path_bytes.is_empty() {
        return FastLocate::NotFound;
    }

    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if cache.path_is_const != 0 || bytes_eq_fast(cache.path_slice(), path_bytes) {
                if cache.kind == CACHE_NUMERIC {
                    let nums = cache.nums_slice();
                    return match walk_locate::<TRUSTED, false>(packet, 0, nums) {
                        Ok(Some(loc)) => FastLocate::Found(loc),
                        Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
                    };
                }
                if cache.kind == CACHE_FIELD0 {
                    let Some((f0_body, f0_val_pos, after_f0)) = read_leading_field0(packet) else {
                        return FastLocate::Fallback;
                    };
                    if cache.f0_count > 0 {
                        let slot0 = &cache.slots[0];
                        if bytes_eq_fast(unsafe { slot0.f0_slice() }, f0_body) {
                            let nums =
                                unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                            return match walk_locate::<TRUSTED, true>(packet, after_f0, nums) {
                                Ok(Some(loc)) => FastLocate::Found(loc),
                                Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                    FastLocate::Fallback
                                }
                            };
                        }
                    }
                    return unsafe {
                        cache_field0_miss_locate::<TRUSTED>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            f0_body,
                            f0_val_pos,
                            after_f0,
                        )
                    };
                }
            }
        }
    }

    unsafe { cache_init_or_update_locate::<TRUSTED>(fcinfo, packet, path_bytes) }
}

#[inline(never)]
unsafe fn fast_locate_non_const<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
) -> (FastLocate<'a>, *mut pg_sys::varlena, *mut pg_sys::varlena) {
    let (path_bytes, path_det, path_raw) = unsafe { unpack_varlena(arg_datum(fcinfo, 1)) };
    let res = unsafe { fast_locate_cached::<TRUSTED>(fcinfo, packet, path_bytes) };
    (res, path_det, path_raw)
}

/// Ultra-lean const-path entry for `exec_op_arrow2_text` / `exec_get_text` that skips even reading
/// or unpacking `arg 1` (`field_path`) when `cache.path_is_const != 0`.
#[inline(always)]
unsafe fn fast_locate_from_fcinfo<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
) -> (FastLocate<'a>, *mut pg_sys::varlena, *mut pg_sys::varlena) {
    if packet.is_empty() {
        return (FastLocate::NotFound, ptr::null_mut(), ptr::null_mut());
    }

    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if cache.path_is_const != 0 {
                if cache.kind == CACHE_NUMERIC {
                    let nums = cache.nums_slice();
                    let res = match walk_locate::<TRUSTED, false>(packet, 0, nums) {
                        Ok(Some(loc)) => FastLocate::Found(loc),
                        Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
                    };
                    return (res, ptr::null_mut(), ptr::null_mut());
                }
                if cache.kind == CACHE_FIELD0 {
                    let Some((f0_body, f0_val_pos, after_f0)) = read_leading_field0(packet) else {
                        return (FastLocate::Fallback, ptr::null_mut(), ptr::null_mut());
                    };
                    if cache.f0_count > 0 {
                        let slot0 = &cache.slots[0];
                        if bytes_eq_fast(unsafe { slot0.f0_slice() }, f0_body) {
                            let nums =
                                unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                            let res = match walk_locate::<TRUSTED, true>(packet, after_f0, nums) {
                                Ok(Some(loc)) => FastLocate::Found(loc),
                                Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                    FastLocate::Fallback
                                }
                            };
                            return (res, ptr::null_mut(), ptr::null_mut());
                        }
                    }
                    let res = unsafe {
                        cache_field0_miss_locate::<TRUSTED>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            f0_body,
                            f0_val_pos,
                            after_f0,
                        )
                    };
                    return (res, ptr::null_mut(), ptr::null_mut());
                }
            }
        }
    }

    unsafe { fast_locate_non_const::<TRUSTED>(fcinfo, packet) }
}

#[cold]
#[inline(never)]
unsafe fn cache_field0_miss_locate<'a, const TRUSTED: bool>(
    cache: &mut PathQueryCache,
    fn_mcxt: pg_sys::MemoryContext,
    packet: &'a [u8],
    f0_body: &'a [u8],
    f0_val_pos: usize,
    after_f0: usize,
) -> FastLocate<'a> {
    let count = usize::from(cache.f0_count);
    for slot in cache.slots.iter().take(count).skip(1) {
        if bytes_eq_fast(unsafe { slot.f0_slice() }, f0_body) {
            let nums = unsafe { slot.nums.get_unchecked(..usize::from(slot.depth)) };
            return match walk_locate::<TRUSTED, true>(packet, after_f0, nums) {
                Ok(Some(loc)) => FastLocate::Found(loc),
                Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
            };
        }
    }

    if !TRUSTED && validate_field0(packet, f0_val_pos, 0).is_err() {
        return FastLocate::NotFound;
    }

    let mut nums = [0u32; MAX_CACHED_DEPTH];
    let Some(depth) = resolve_segments_from_field0(f0_body, cache.path_slice(), &mut nums) else {
        return FastLocate::Fallback;
    };

    if !fn_mcxt.is_null() {
        let slot_idx = usize::from(cache.f0_next);
        if unsafe { cache.slots[slot_idx].store(fn_mcxt, f0_body, &nums, depth) } {
            if (cache.f0_count as usize) < F0_SLOTS {
                cache.f0_count += 1;
            }
            cache.f0_next = ((slot_idx + 1) % F0_SLOTS) as u8;
        }
    }

    match walk_locate::<TRUSTED, true>(packet, after_f0, &nums[..depth]) {
        Ok(Some(loc)) => FastLocate::Found(loc),
        Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
    }
}

#[cold]
#[inline(never)]
unsafe fn get_or_alloc_cache(
    fcinfo: pg_sys::FunctionCallInfo,
) -> Option<&'static mut PathQueryCache> {
    let flinfo = unsafe { (*fcinfo).flinfo };
    if flinfo.is_null() {
        return None;
    }
    let extra = unsafe { (*flinfo).fn_extra };
    if !extra.is_null() {
        return Some(unsafe { &mut *extra.cast::<PathQueryCache>() });
    }
    let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
    if fn_mcxt.is_null() {
        return None;
    }
    let mem = unsafe { pg_sys::MemoryContextAllocZero(fn_mcxt, size_of::<PathQueryCache>()) };
    if mem.is_null() {
        return None;
    }
    unsafe {
        (*flinfo).fn_extra = mem;
        Some(&mut *mem.cast::<PathQueryCache>())
    }
}

#[cold]
#[inline(never)]
unsafe fn cache_init_or_update_locate<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
    path_bytes: &[u8],
) -> FastLocate<'a> {
    let mut nums = [0u32; MAX_CACHED_DEPTH];
    if let Some(depth) = parse_numeric_dot_path_bytes(path_bytes, &mut nums) {
        if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
            if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
                let flinfo = unsafe { (*fcinfo).flinfo };
                cache.kind = CACHE_NUMERIC;
                cache.depth = depth as u8;
                cache.path_len = path_bytes.len() as u16;
                cache.f0_count = 0;
                cache.f0_next = 0;
                cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
                cache.schema_is_const = 0;
                cache.nums[..depth].copy_from_slice(&nums[..depth]);
                cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            }
        }
        return match walk_locate::<TRUSTED, false>(packet, 0, &nums[..depth]) {
            Ok(Some(loc)) => FastLocate::Found(loc),
            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
        };
    }

    let Some((f0_body, f0_val_pos, after_f0)) = read_leading_field0(packet) else {
        return FastLocate::Fallback;
    };
    if !TRUSTED && validate_field0(packet, f0_val_pos, 0).is_err() {
        return FastLocate::NotFound;
    }

    let Some(depth) = resolve_segments_from_field0(f0_body, path_bytes, &mut nums) else {
        return FastLocate::Fallback;
    };

    if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
        if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
            let flinfo = unsafe { (*fcinfo).flinfo };
            let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
            cache.kind = CACHE_FIELD0;
            cache.depth = 0;
            cache.path_len = path_bytes.len() as u16;
            cache.f0_count = 0;
            cache.f0_next = 0;
            cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
            cache.schema_is_const = 0;
            cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            if !fn_mcxt.is_null() && unsafe { cache.slots[0].store(fn_mcxt, f0_body, &nums, depth) }
            {
                cache.f0_count = 1;
                cache.f0_next = 1;
            }
        }
    }

    match walk_locate::<TRUSTED, true>(packet, after_f0, &nums[..depth]) {
        Ok(Some(loc)) => FastLocate::Found(loc),
        Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
    }
}

enum FastSubMsg<'a> {
    Found(&'a [u8]),
    NotFound,
    Fallback,
}

#[inline(always)]
unsafe fn fast_submsg_cached<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
    path_bytes: &[u8],
) -> FastSubMsg<'a> {
    if packet.is_empty() || path_bytes.is_empty() {
        return FastSubMsg::NotFound;
    }

    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if cache.path_is_const != 0 || bytes_eq_fast(cache.path_slice(), path_bytes) {
                if cache.kind == CACHE_NUMERIC {
                    let nums = cache.nums_slice();
                    return match walk_submsg::<TRUSTED, false>(packet, 0, nums) {
                        Ok(Some(sub)) => FastSubMsg::Found(sub),
                        Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
                    };
                }
                if cache.kind == CACHE_FIELD0 {
                    let Some((f0_body, f0_val_pos, after_f0)) = read_leading_field0(packet) else {
                        return FastSubMsg::Fallback;
                    };
                    if cache.f0_count > 0 {
                        let slot0 = &cache.slots[0];
                        if bytes_eq_fast(unsafe { slot0.f0_slice() }, f0_body) {
                            let nums =
                                unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                            return match walk_submsg::<TRUSTED, true>(packet, after_f0, nums) {
                                Ok(Some(sub)) => FastSubMsg::Found(sub),
                                Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                    FastSubMsg::Fallback
                                }
                            };
                        }
                    }
                    return unsafe {
                        cache_field0_miss_submsg::<TRUSTED>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            f0_body,
                            f0_val_pos,
                            after_f0,
                        )
                    };
                }
            }
        }
    }

    unsafe { cache_init_or_update_submsg::<TRUSTED>(fcinfo, packet, path_bytes) }
}

#[cold]
#[inline(never)]
unsafe fn cache_field0_miss_submsg<'a, const TRUSTED: bool>(
    cache: &mut PathQueryCache,
    fn_mcxt: pg_sys::MemoryContext,
    packet: &'a [u8],
    f0_body: &'a [u8],
    f0_val_pos: usize,
    after_f0: usize,
) -> FastSubMsg<'a> {
    let count = usize::from(cache.f0_count);
    for slot in cache.slots.iter().take(count).skip(1) {
        if bytes_eq_fast(unsafe { slot.f0_slice() }, f0_body) {
            let nums = unsafe { slot.nums.get_unchecked(..usize::from(slot.depth)) };
            return match walk_submsg::<TRUSTED, true>(packet, after_f0, nums) {
                Ok(Some(sub)) => FastSubMsg::Found(sub),
                Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
            };
        }
    }

    if !TRUSTED && validate_field0(packet, f0_val_pos, 0).is_err() {
        return FastSubMsg::NotFound;
    }

    let mut nums = [0u32; MAX_CACHED_DEPTH];
    let Some(depth) = resolve_segments_from_field0(f0_body, cache.path_slice(), &mut nums) else {
        return FastSubMsg::Fallback;
    };

    if !fn_mcxt.is_null() {
        let slot_idx = usize::from(cache.f0_next);
        if unsafe { cache.slots[slot_idx].store(fn_mcxt, f0_body, &nums, depth) } {
            if (cache.f0_count as usize) < F0_SLOTS {
                cache.f0_count += 1;
            }
            cache.f0_next = ((slot_idx + 1) % F0_SLOTS) as u8;
        }
    }

    match walk_submsg::<TRUSTED, true>(packet, after_f0, &nums[..depth]) {
        Ok(Some(sub)) => FastSubMsg::Found(sub),
        Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
    }
}

#[cold]
#[inline(never)]
unsafe fn cache_init_or_update_submsg<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
    path_bytes: &[u8],
) -> FastSubMsg<'a> {
    let mut nums = [0u32; MAX_CACHED_DEPTH];
    if let Some(depth) = parse_numeric_dot_path_bytes(path_bytes, &mut nums) {
        if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
            if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
                let flinfo = unsafe { (*fcinfo).flinfo };
                cache.kind = CACHE_NUMERIC;
                cache.depth = depth as u8;
                cache.path_len = path_bytes.len() as u16;
                cache.f0_count = 0;
                cache.f0_next = 0;
                cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
                cache.schema_is_const = 0;
                cache.nums[..depth].copy_from_slice(&nums[..depth]);
                cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            }
        }
        return match walk_submsg::<TRUSTED, false>(packet, 0, &nums[..depth]) {
            Ok(Some(sub)) => FastSubMsg::Found(sub),
            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
        };
    }

    let Some((f0_body, f0_val_pos, after_f0)) = read_leading_field0(packet) else {
        return FastSubMsg::Fallback;
    };
    if !TRUSTED && validate_field0(packet, f0_val_pos, 0).is_err() {
        return FastSubMsg::NotFound;
    }

    let Some(depth) = resolve_segments_from_field0(f0_body, path_bytes, &mut nums) else {
        return FastSubMsg::Fallback;
    };

    if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
        if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
            let flinfo = unsafe { (*fcinfo).flinfo };
            let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
            cache.kind = CACHE_FIELD0;
            cache.depth = 0;
            cache.path_len = path_bytes.len() as u16;
            cache.f0_count = 0;
            cache.f0_next = 0;
            cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
            cache.schema_is_const = 0;
            cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            if !fn_mcxt.is_null() && unsafe { cache.slots[0].store(fn_mcxt, f0_body, &nums, depth) }
            {
                cache.f0_count = 1;
                cache.f0_next = 1;
            }
        }
    }

    match walk_submsg::<TRUSTED, true>(packet, after_f0, &nums[..depth]) {
        Ok(Some(sub)) => FastSubMsg::Found(sub),
        Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
    }
}

// ============================================================================
// External Field #0 Schema Cached Path Resolution Engine (3-arg Overloads)
// ============================================================================

#[inline(always)]
unsafe fn fn_extra_is_ext(fcinfo: pg_sys::FunctionCallInfo) -> bool {
    let flinfo = unsafe { (*fcinfo).flinfo };
    if flinfo.is_null() {
        return false;
    }
    let extra = unsafe { (*flinfo).fn_extra };
    if extra.is_null() {
        return false;
    }
    let kind = unsafe { (*extra.cast::<PathQueryCache>()).kind };
    kind == CACHE_EXT_SCHEMA || kind == CACHE_EXT_NUMERIC
}

/// Validates `schema_bytes` and resolves `path_bytes` into `nums[..depth]`.
/// Raises a PostgreSQL error if `schema_bytes` is malformed or contains non-Field-#0 data.
#[cold]
#[inline(never)]
fn validate_ext_schema_and_resolve(
    schema_bytes: &[u8],
    path_bytes: &[u8],
    nums: &mut [u32; MAX_CACHED_DEPTH],
) -> Option<usize> {
    unsafe {
        pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            let single_body = match validate_and_inspect_external_schema(schema_bytes) {
                Ok(opt) => opt,
                Err(e) => pgrx::error!("{e}"),
            };
            if let Some(f0_body) = single_body {
                resolve_segments_from_field0(f0_body, path_bytes, nums)
            } else if let Some(meta) = read_field0_schema_meta(schema_bytes) {
                resolve_segments_from_schema_meta(&meta, path_bytes, nums)
            } else {
                None
            }
        })
    }
}

/// Validates `schema_bytes` without resolving a path (used for numeric paths or empty paths).
#[cold]
#[inline(never)]
fn validate_ext_schema_only(schema_bytes: &[u8]) {
    unsafe {
        pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            if let Err(e) = validate_and_inspect_external_schema(schema_bytes) {
                pgrx::error!("{e}");
            }
        })
    }
}

type FastLocateExtResult<'a> = (
    FastLocate<'a>,
    *mut pg_sys::varlena,
    *mut pg_sys::varlena,
    *mut pg_sys::varlena,
    *mut pg_sys::varlena,
);

#[inline(always)]
unsafe fn fast_locate_ext_from_fcinfo<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
) -> FastLocateExtResult<'a> {
    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if cache.path_is_const != 0 && cache.f0_count > 0 {
                if cache.kind == CACHE_EXT_SCHEMA {
                    if cache.schema_is_const != 0 {
                        let slot0 = &cache.slots[0];
                        let nums = unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                        let res = match walk_locate::<TRUSTED, true>(packet, 0, nums) {
                            Ok(Some(loc)) => FastLocate::Found(loc),
                            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastLocate::Fallback
                            }
                        };
                        return (
                            res,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        );
                    }
                    let (schema_bytes, s_det, s_raw) =
                        unsafe { unpack_varlena(arg_datum(fcinfo, 2)) };
                    if schema_bytes.is_empty() {
                        return (
                            FastLocate::Fallback,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            s_det,
                            s_raw,
                        );
                    }
                    let slot0 = &cache.slots[0];
                    if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                        let nums = unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                        let res = match walk_locate::<TRUSTED, true>(packet, 0, nums) {
                            Ok(Some(loc)) => FastLocate::Found(loc),
                            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastLocate::Fallback
                            }
                        };
                        return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                    }
                    let res = unsafe {
                        cache_ext_schema_miss_locate::<TRUSTED, true>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            schema_bytes,
                        )
                    };
                    return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                }
                if cache.kind == CACHE_EXT_NUMERIC {
                    if cache.schema_is_const != 0 {
                        let nums = cache.nums_slice();
                        let res = match walk_locate::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(loc)) => FastLocate::Found(loc),
                            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastLocate::Fallback
                            }
                        };
                        return (
                            res,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        );
                    }
                    let (schema_bytes, s_det, s_raw) =
                        unsafe { unpack_varlena(arg_datum(fcinfo, 2)) };
                    if schema_bytes.is_empty() {
                        let nums = cache.nums_slice();
                        let res = match walk_locate::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(loc)) => FastLocate::Found(loc),
                            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastLocate::Fallback
                            }
                        };
                        return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                    }
                    let slot0 = &cache.slots[0];
                    if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                        let nums = cache.nums_slice();
                        let res = match walk_locate::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(loc)) => FastLocate::Found(loc),
                            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastLocate::Fallback
                            }
                        };
                        return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                    }
                    let res = unsafe {
                        cache_ext_schema_miss_locate::<TRUSTED, false>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            schema_bytes,
                        )
                    };
                    return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                }
            }
        }
    }

    unsafe { fast_locate_ext_non_const::<TRUSTED>(fcinfo, packet) }
}

#[inline(never)]
unsafe fn fast_locate_ext_non_const<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
) -> FastLocateExtResult<'a> {
    let (path_bytes, path_det, path_raw) = unsafe { unpack_varlena(arg_datum(fcinfo, 1)) };
    let (schema_bytes, s_det, s_raw) = unsafe { unpack_varlena(arg_datum(fcinfo, 2)) };

    if schema_bytes.is_empty() {
        return (FastLocate::Fallback, path_det, path_raw, s_det, s_raw);
    }

    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if (cache.kind == CACHE_EXT_SCHEMA || cache.kind == CACHE_EXT_NUMERIC)
                && (cache.path_is_const != 0 || bytes_eq_fast(cache.path_slice(), path_bytes))
            {
                if cache.kind == CACHE_EXT_SCHEMA {
                    if cache.f0_count > 0 {
                        let slot0 = &cache.slots[0];
                        if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                            let nums =
                                unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                            let res = match walk_locate::<TRUSTED, true>(packet, 0, nums) {
                                Ok(Some(loc)) => FastLocate::Found(loc),
                                Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                    FastLocate::Fallback
                                }
                            };
                            return (res, path_det, path_raw, s_det, s_raw);
                        }
                    }
                    let res = unsafe {
                        cache_ext_schema_miss_locate::<TRUSTED, true>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            schema_bytes,
                        )
                    };
                    return (res, path_det, path_raw, s_det, s_raw);
                }
                if cache.f0_count > 0 {
                    let slot0 = &cache.slots[0];
                    if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                        let nums = cache.nums_slice();
                        let res = match walk_locate::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(loc)) => FastLocate::Found(loc),
                            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastLocate::Fallback
                            }
                        };
                        return (res, path_det, path_raw, s_det, s_raw);
                    }
                }
                let res = unsafe {
                    cache_ext_schema_miss_locate::<TRUSTED, false>(
                        cache,
                        (*flinfo).fn_mcxt,
                        packet,
                        schema_bytes,
                    )
                };
                return (res, path_det, path_raw, s_det, s_raw);
            }
        }
    }

    let res = unsafe {
        cache_init_or_update_ext_locate::<TRUSTED>(fcinfo, packet, path_bytes, schema_bytes)
    };
    (res, path_det, path_raw, s_det, s_raw)
}

#[cold]
#[inline(never)]
unsafe fn cache_ext_schema_miss_locate<'a, const TRUSTED: bool, const BAIL_ON_F0: bool>(
    cache: &mut PathQueryCache,
    fn_mcxt: pg_sys::MemoryContext,
    packet: &'a [u8],
    schema_bytes: &[u8],
) -> FastLocate<'a> {
    let count = usize::from(cache.f0_count);
    for slot in cache.slots.iter().take(count).skip(1) {
        if bytes_eq_fast(unsafe { slot.f0_slice() }, schema_bytes) {
            let nums = if BAIL_ON_F0 {
                unsafe { slot.nums.get_unchecked(..usize::from(slot.depth)) }
            } else {
                cache.nums_slice()
            };
            return match walk_locate::<TRUSTED, BAIL_ON_F0>(packet, 0, nums) {
                Ok(Some(loc)) => FastLocate::Found(loc),
                Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
            };
        }
    }

    if !BAIL_ON_F0 {
        validate_ext_schema_only(schema_bytes);
        let depth = usize::from(cache.depth);
        if !fn_mcxt.is_null() {
            let slot_idx = usize::from(cache.f0_next);
            let nums_copy = cache.nums;
            if unsafe { cache.slots[slot_idx].store(fn_mcxt, schema_bytes, &nums_copy, depth) } {
                if (cache.f0_count as usize) < F0_SLOTS {
                    cache.f0_count += 1;
                }
                cache.f0_next = ((slot_idx + 1) % F0_SLOTS) as u8;
            }
        }
        return match walk_locate::<TRUSTED, false>(packet, 0, cache.nums_slice()) {
            Ok(Some(loc)) => FastLocate::Found(loc),
            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
        };
    }

    let mut nums = [0u32; MAX_CACHED_DEPTH];
    let Some(depth) = validate_ext_schema_and_resolve(schema_bytes, cache.path_slice(), &mut nums)
    else {
        return FastLocate::Fallback;
    };

    if !fn_mcxt.is_null() {
        let slot_idx = usize::from(cache.f0_next);
        if unsafe { cache.slots[slot_idx].store(fn_mcxt, schema_bytes, &nums, depth) } {
            if (cache.f0_count as usize) < F0_SLOTS {
                cache.f0_count += 1;
            }
            cache.f0_next = ((slot_idx + 1) % F0_SLOTS) as u8;
        }
    }

    match walk_locate::<TRUSTED, true>(packet, 0, &nums[..depth]) {
        Ok(Some(loc)) => FastLocate::Found(loc),
        Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
    }
}

#[cold]
#[inline(never)]
unsafe fn cache_init_or_update_ext_locate<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
    path_bytes: &[u8],
    schema_bytes: &[u8],
) -> FastLocate<'a> {
    if path_bytes.is_empty() {
        validate_ext_schema_only(schema_bytes);
        return FastLocate::NotFound;
    }

    let mut nums = [0u32; MAX_CACHED_DEPTH];
    if let Some(depth) = parse_numeric_dot_path_bytes(path_bytes, &mut nums) {
        validate_ext_schema_only(schema_bytes);
        if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
            if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
                let flinfo = unsafe { (*fcinfo).flinfo };
                let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
                cache.kind = CACHE_EXT_NUMERIC;
                cache.depth = depth as u8;
                cache.path_len = path_bytes.len() as u16;
                cache.f0_count = 0;
                cache.f0_next = 0;
                cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
                cache.schema_is_const = u8::from(unsafe { is_arg_const(flinfo, 2) });
                cache.nums[..depth].copy_from_slice(&nums[..depth]);
                cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
                if !fn_mcxt.is_null()
                    && unsafe { cache.slots[0].store(fn_mcxt, schema_bytes, &nums, depth) }
                {
                    cache.f0_count = 1;
                    cache.f0_next = 1;
                }
            }
        }
        return match walk_locate::<TRUSTED, false>(packet, 0, &nums[..depth]) {
            Ok(Some(loc)) => FastLocate::Found(loc),
            Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
        };
    }

    let Some(depth) = validate_ext_schema_and_resolve(schema_bytes, path_bytes, &mut nums) else {
        return FastLocate::Fallback;
    };

    if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
        if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
            let flinfo = unsafe { (*fcinfo).flinfo };
            let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
            cache.kind = CACHE_EXT_SCHEMA;
            cache.depth = 0;
            cache.path_len = path_bytes.len() as u16;
            cache.f0_count = 0;
            cache.f0_next = 0;
            cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
            cache.schema_is_const = u8::from(unsafe { is_arg_const(flinfo, 2) });
            cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            if !fn_mcxt.is_null()
                && unsafe { cache.slots[0].store(fn_mcxt, schema_bytes, &nums, depth) }
            {
                cache.f0_count = 1;
                cache.f0_next = 1;
            }
        }
    }

    match walk_locate::<TRUSTED, true>(packet, 0, &nums[..depth]) {
        Ok(Some(loc)) => FastLocate::Found(loc),
        Ok(None) | Err(WalkBail::Malformed) => FastLocate::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastLocate::Fallback,
    }
}

type FastSubMsgExtResult<'a> = (
    FastSubMsg<'a>,
    *mut pg_sys::varlena,
    *mut pg_sys::varlena,
    *mut pg_sys::varlena,
    *mut pg_sys::varlena,
);

#[inline(always)]
unsafe fn fast_submsg_ext_from_fcinfo<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
) -> FastSubMsgExtResult<'a> {
    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if cache.path_is_const != 0 && cache.f0_count > 0 {
                if cache.kind == CACHE_EXT_SCHEMA {
                    if cache.schema_is_const != 0 {
                        let slot0 = &cache.slots[0];
                        let nums = unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                        let res = match walk_submsg::<TRUSTED, true>(packet, 0, nums) {
                            Ok(Some(sub)) => FastSubMsg::Found(sub),
                            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastSubMsg::Fallback
                            }
                        };
                        return (
                            res,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        );
                    }
                    let (schema_bytes, s_det, s_raw) =
                        unsafe { unpack_varlena(arg_datum(fcinfo, 2)) };
                    if schema_bytes.is_empty() {
                        return (
                            FastSubMsg::Fallback,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            s_det,
                            s_raw,
                        );
                    }
                    let slot0 = &cache.slots[0];
                    if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                        let nums = unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                        let res = match walk_submsg::<TRUSTED, true>(packet, 0, nums) {
                            Ok(Some(sub)) => FastSubMsg::Found(sub),
                            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastSubMsg::Fallback
                            }
                        };
                        return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                    }
                    let res = unsafe {
                        cache_ext_schema_miss_submsg::<TRUSTED, true>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            schema_bytes,
                        )
                    };
                    return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                }
                if cache.kind == CACHE_EXT_NUMERIC {
                    if cache.schema_is_const != 0 {
                        let nums = cache.nums_slice();
                        let res = match walk_submsg::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(sub)) => FastSubMsg::Found(sub),
                            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastSubMsg::Fallback
                            }
                        };
                        return (
                            res,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        );
                    }
                    let (schema_bytes, s_det, s_raw) =
                        unsafe { unpack_varlena(arg_datum(fcinfo, 2)) };
                    if schema_bytes.is_empty() {
                        let nums = cache.nums_slice();
                        let res = match walk_submsg::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(sub)) => FastSubMsg::Found(sub),
                            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastSubMsg::Fallback
                            }
                        };
                        return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                    }
                    let slot0 = &cache.slots[0];
                    if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                        let nums = cache.nums_slice();
                        let res = match walk_submsg::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(sub)) => FastSubMsg::Found(sub),
                            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastSubMsg::Fallback
                            }
                        };
                        return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                    }
                    let res = unsafe {
                        cache_ext_schema_miss_submsg::<TRUSTED, false>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            schema_bytes,
                        )
                    };
                    return (res, ptr::null_mut(), ptr::null_mut(), s_det, s_raw);
                }
            }
        }
    }

    unsafe { fast_submsg_ext_non_const::<TRUSTED>(fcinfo, packet) }
}

#[inline(never)]
unsafe fn fast_submsg_ext_non_const<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
) -> FastSubMsgExtResult<'a> {
    let (path_bytes, path_det, path_raw) = unsafe { unpack_varlena(arg_datum(fcinfo, 1)) };
    let (schema_bytes, s_det, s_raw) = unsafe { unpack_varlena(arg_datum(fcinfo, 2)) };

    if schema_bytes.is_empty() {
        return (FastSubMsg::Fallback, path_det, path_raw, s_det, s_raw);
    }

    let flinfo = unsafe { (*fcinfo).flinfo };
    if !flinfo.is_null() {
        let extra = unsafe { (*flinfo).fn_extra };
        if !extra.is_null() {
            let cache = unsafe { &mut *extra.cast::<PathQueryCache>() };
            if (cache.kind == CACHE_EXT_SCHEMA || cache.kind == CACHE_EXT_NUMERIC)
                && (cache.path_is_const != 0 || bytes_eq_fast(cache.path_slice(), path_bytes))
            {
                if cache.kind == CACHE_EXT_SCHEMA {
                    if cache.f0_count > 0 {
                        let slot0 = &cache.slots[0];
                        if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                            let nums =
                                unsafe { slot0.nums.get_unchecked(..usize::from(slot0.depth)) };
                            let res = match walk_submsg::<TRUSTED, true>(packet, 0, nums) {
                                Ok(Some(sub)) => FastSubMsg::Found(sub),
                                Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                    FastSubMsg::Fallback
                                }
                            };
                            return (res, path_det, path_raw, s_det, s_raw);
                        }
                    }
                    let res = unsafe {
                        cache_ext_schema_miss_submsg::<TRUSTED, true>(
                            cache,
                            (*flinfo).fn_mcxt,
                            packet,
                            schema_bytes,
                        )
                    };
                    return (res, path_det, path_raw, s_det, s_raw);
                }
                if cache.f0_count > 0 {
                    let slot0 = &cache.slots[0];
                    if bytes_eq_fast(unsafe { slot0.f0_slice() }, schema_bytes) {
                        let nums = cache.nums_slice();
                        let res = match walk_submsg::<TRUSTED, false>(packet, 0, nums) {
                            Ok(Some(sub)) => FastSubMsg::Found(sub),
                            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => {
                                FastSubMsg::Fallback
                            }
                        };
                        return (res, path_det, path_raw, s_det, s_raw);
                    }
                }
                let res = unsafe {
                    cache_ext_schema_miss_submsg::<TRUSTED, false>(
                        cache,
                        (*flinfo).fn_mcxt,
                        packet,
                        schema_bytes,
                    )
                };
                return (res, path_det, path_raw, s_det, s_raw);
            }
        }
    }

    let res = unsafe {
        cache_init_or_update_ext_submsg::<TRUSTED>(fcinfo, packet, path_bytes, schema_bytes)
    };
    (res, path_det, path_raw, s_det, s_raw)
}

#[cold]
#[inline(never)]
unsafe fn cache_ext_schema_miss_submsg<'a, const TRUSTED: bool, const BAIL_ON_F0: bool>(
    cache: &mut PathQueryCache,
    fn_mcxt: pg_sys::MemoryContext,
    packet: &'a [u8],
    schema_bytes: &[u8],
) -> FastSubMsg<'a> {
    let count = usize::from(cache.f0_count);
    for slot in cache.slots.iter().take(count).skip(1) {
        if bytes_eq_fast(unsafe { slot.f0_slice() }, schema_bytes) {
            let nums = if BAIL_ON_F0 {
                unsafe { slot.nums.get_unchecked(..usize::from(slot.depth)) }
            } else {
                cache.nums_slice()
            };
            return match walk_submsg::<TRUSTED, BAIL_ON_F0>(packet, 0, nums) {
                Ok(Some(sub)) => FastSubMsg::Found(sub),
                Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
                Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
            };
        }
    }

    if !BAIL_ON_F0 {
        validate_ext_schema_only(schema_bytes);
        let depth = usize::from(cache.depth);
        if !fn_mcxt.is_null() {
            let slot_idx = usize::from(cache.f0_next);
            let nums_copy = cache.nums;
            if unsafe { cache.slots[slot_idx].store(fn_mcxt, schema_bytes, &nums_copy, depth) } {
                if (cache.f0_count as usize) < F0_SLOTS {
                    cache.f0_count += 1;
                }
                cache.f0_next = ((slot_idx + 1) % F0_SLOTS) as u8;
            }
        }
        return match walk_submsg::<TRUSTED, false>(packet, 0, cache.nums_slice()) {
            Ok(Some(sub)) => FastSubMsg::Found(sub),
            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
        };
    }

    let mut nums = [0u32; MAX_CACHED_DEPTH];
    let Some(depth) = validate_ext_schema_and_resolve(schema_bytes, cache.path_slice(), &mut nums)
    else {
        return FastSubMsg::Fallback;
    };

    if !fn_mcxt.is_null() {
        let slot_idx = usize::from(cache.f0_next);
        if unsafe { cache.slots[slot_idx].store(fn_mcxt, schema_bytes, &nums, depth) } {
            if (cache.f0_count as usize) < F0_SLOTS {
                cache.f0_count += 1;
            }
            cache.f0_next = ((slot_idx + 1) % F0_SLOTS) as u8;
        }
    }

    match walk_submsg::<TRUSTED, true>(packet, 0, &nums[..depth]) {
        Ok(Some(sub)) => FastSubMsg::Found(sub),
        Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
    }
}

#[cold]
#[inline(never)]
unsafe fn cache_init_or_update_ext_submsg<'a, const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &'a [u8],
    path_bytes: &[u8],
    schema_bytes: &[u8],
) -> FastSubMsg<'a> {
    if path_bytes.is_empty() {
        validate_ext_schema_only(schema_bytes);
        return FastSubMsg::NotFound;
    }

    let mut nums = [0u32; MAX_CACHED_DEPTH];
    if let Some(depth) = parse_numeric_dot_path_bytes(path_bytes, &mut nums) {
        validate_ext_schema_only(schema_bytes);
        if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
            if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
                let flinfo = unsafe { (*fcinfo).flinfo };
                let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
                cache.kind = CACHE_EXT_NUMERIC;
                cache.depth = depth as u8;
                cache.path_len = path_bytes.len() as u16;
                cache.f0_count = 0;
                cache.f0_next = 0;
                cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
                cache.schema_is_const = u8::from(unsafe { is_arg_const(flinfo, 2) });
                cache.nums[..depth].copy_from_slice(&nums[..depth]);
                cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
                if !fn_mcxt.is_null()
                    && unsafe { cache.slots[0].store(fn_mcxt, schema_bytes, &nums, depth) }
                {
                    cache.f0_count = 1;
                    cache.f0_next = 1;
                }
            }
        }
        return match walk_submsg::<TRUSTED, false>(packet, 0, &nums[..depth]) {
            Ok(Some(sub)) => FastSubMsg::Found(sub),
            Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
            Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
        };
    }

    let Some(depth) = validate_ext_schema_and_resolve(schema_bytes, path_bytes, &mut nums) else {
        return FastSubMsg::Fallback;
    };

    if path_bytes.len() <= MAX_CACHED_PATH_BYTES {
        if let Some(cache) = unsafe { get_or_alloc_cache(fcinfo) } {
            let flinfo = unsafe { (*fcinfo).flinfo };
            let fn_mcxt = unsafe { (*flinfo).fn_mcxt };
            cache.kind = CACHE_EXT_SCHEMA;
            cache.depth = 0;
            cache.path_len = path_bytes.len() as u16;
            cache.f0_count = 0;
            cache.f0_next = 0;
            cache.path_is_const = u8::from(unsafe { is_arg_const(flinfo, 1) });
            cache.schema_is_const = u8::from(unsafe { is_arg_const(flinfo, 2) });
            cache.path_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            if !fn_mcxt.is_null()
                && unsafe { cache.slots[0].store(fn_mcxt, schema_bytes, &nums, depth) }
            {
                cache.f0_count = 1;
                cache.f0_next = 1;
            }
        }
    }

    match walk_submsg::<TRUSTED, true>(packet, 0, &nums[..depth]) {
        Ok(Some(sub)) => FastSubMsg::Found(sub),
        Ok(None) | Err(WalkBail::Malformed) => FastSubMsg::NotFound,
        Err(WalkBail::ExtraField0 | WalkBail::MergedSubMsg) => FastSubMsg::Fallback,
    }
}

// ============================================================================
// Core Typed & Operator Extraction Implementations
// ============================================================================

/// Returns a located field formatted as PostgreSQL `text` (used by `->>`).
///
/// String, boolean, and integer wire types stay 100% Plain Old Frame with zero Rust heap
/// allocation; float/bytes/container types delegate to a guarded cold helper.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn located_to_text_datum<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &[u8],
    loc: LocatedField<'_>,
    packet_detoasted: *mut pg_sys::varlena,
    packet_raw: *mut pg_sys::varlena,
    path_detoasted: *mut pg_sys::varlena,
    path_raw: *mut pg_sys::varlena,
) -> pg_sys::Datum {
    if loc.wire_type == WIRE_STRING {
        if !TRUSTED && validate_utf8(loc.payload).is_err() {
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return return_null(fcinfo);
            }
        }
        let datum = unsafe { alloc_pg_varlena_pof(loc.payload) };
        unsafe {
            free_if_detoasted(packet_detoasted, packet_raw);
            free_if_detoasted(path_detoasted, path_raw);
            return return_datum(fcinfo, datum);
        }
    }
    unsafe {
        located_non_string_to_text_datum::<TRUSTED>(
            fcinfo,
            packet,
            loc,
            packet_detoasted,
            packet_raw,
            path_detoasted,
            path_raw,
        )
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn located_non_string_to_text_datum<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &[u8],
    loc: LocatedField<'_>,
    packet_detoasted: *mut pg_sys::varlena,
    packet_raw: *mut pg_sys::varlena,
    path_detoasted: *mut pg_sys::varlena,
    path_raw: *mut pg_sys::varlena,
) -> pg_sys::Datum {
    match loc.wire_type {
        WIRE_BOOL_FALSE => {
            let datum = unsafe { alloc_pg_varlena_pof(b"false") };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_BOOL_TRUE => {
            let datum = unsafe { alloc_pg_varlena_pof(b"true") };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_UINT => {
            let Some((v, _)) = decode_varint(loc.payload) else {
                unsafe {
                    free_if_detoasted(packet_detoasted, packet_raw);
                    free_if_detoasted(path_detoasted, path_raw);
                    return return_null(fcinfo);
                }
            };
            let mut buf = [0u8; 20];
            let s = format_u64_stack(v, &mut buf);
            let datum = unsafe { alloc_pg_varlena_pof(s) };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_SINT => {
            let Some((v, _)) = decode_varint(loc.payload) else {
                unsafe {
                    free_if_detoasted(packet_detoasted, packet_raw);
                    free_if_detoasted(path_detoasted, path_raw);
                    return return_null(fcinfo);
                }
            };
            let mut buf = [0u8; 21];
            let s = format_i64_stack(decode_zigzag(v), &mut buf);
            let datum = unsafe { alloc_pg_varlena_pof(s) };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_FIXED32 => {
            let Ok(raw) = <[u8; 4]>::try_from(loc.payload) else {
                unsafe {
                    free_if_detoasted(packet_detoasted, packet_raw);
                    free_if_detoasted(path_detoasted, path_raw);
                    return return_null(fcinfo);
                }
            };
            let mut buf = [0u8; 20];
            let s = format_u64_stack(u64::from(u32::from_le_bytes(raw)), &mut buf);
            let datum = unsafe { alloc_pg_varlena_pof(s) };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_FIXED64 => {
            let Ok(raw) = <[u8; 8]>::try_from(loc.payload) else {
                unsafe {
                    free_if_detoasted(packet_detoasted, packet_raw);
                    free_if_detoasted(path_detoasted, path_raw);
                    return return_null(fcinfo);
                }
            };
            let mut buf = [0u8; 20];
            let s = format_u64_stack(u64::from_le_bytes(raw), &mut buf);
            let datum = unsafe { alloc_pg_varlena_pof(s) };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_SFIXED32 => {
            let Ok(raw) = <[u8; 4]>::try_from(loc.payload) else {
                unsafe {
                    free_if_detoasted(packet_detoasted, packet_raw);
                    free_if_detoasted(path_detoasted, path_raw);
                    return return_null(fcinfo);
                }
            };
            let mut buf = [0u8; 21];
            let s = format_i64_stack(i64::from(i32::from_le_bytes(raw)), &mut buf);
            let datum = unsafe { alloc_pg_varlena_pof(s) };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        WIRE_SFIXED64 => {
            let Ok(raw) = <[u8; 8]>::try_from(loc.payload) else {
                unsafe {
                    free_if_detoasted(packet_detoasted, packet_raw);
                    free_if_detoasted(path_detoasted, path_raw);
                    return return_null(fcinfo);
                }
            };
            let mut buf = [0u8; 21];
            let s = format_i64_stack(i64::from_le_bytes(raw), &mut buf);
            let datum = unsafe { alloc_pg_varlena_pof(s) };
            unsafe {
                free_if_detoasted(packet_detoasted, packet_raw);
                free_if_detoasted(path_detoasted, path_raw);
                return_datum(fcinfo, datum)
            }
        }
        _ => unsafe {
            arrow2_text_complex_cold::<TRUSTED>(
                fcinfo,
                packet,
                loc.container,
                loc.raw_val_pos,
                loc.wire_type,
                packet_detoasted,
                packet_raw,
                path_detoasted,
                path_raw,
            )
        },
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn arrow2_text_complex_cold<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &[u8],
    container: &[u8],
    raw_val_pos: usize,
    wt: u8,
    packet_detoasted: *mut pg_sys::varlena,
    packet_raw: *mut pg_sys::varlena,
    path_detoasted: *mut pg_sys::varlena,
    path_raw: *mut pg_sys::varlena,
) -> pg_sys::Datum {
    // Re-run via full resolver when container/complex types need SchemaMeta or field_num.
    let res = unsafe {
        pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            if matches!(wt, WIRE_FLOAT32 | WIRE_FLOAT64 | WIRE_BYTES) {
                let s = path::extract_non_string_as_text(
                    container,
                    0,
                    &container[raw_val_pos..],
                    wt,
                    None,
                );
                return s.map(|v| alloc_pg_varlena_guarded(v.as_bytes()));
            }
            // SubMsg / Array / Map / Extended: run full path resolution with SchemaMeta.
            let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
            let res = core::str::from_utf8(pth)
                .ok()
                .and_then(|path_str| path::get_text_any_ex(packet, path_str, TRUSTED))
                .map(|s| alloc_pg_varlena_guarded(s.as_bytes()));
            free_if_detoasted(p_det, p_raw);
            res
        })
    };
    unsafe {
        free_if_detoasted(packet_detoasted, packet_raw);
        free_if_detoasted(path_detoasted, path_raw);
        match res {
            Some(d) => return_datum(fcinfo, d),
            None => return_null(fcinfo),
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn arrow2_text_fallback_cold<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &[u8],
    packet_detoasted: *mut pg_sys::varlena,
    packet_raw: *mut pg_sys::varlena,
    path_detoasted: *mut pg_sys::varlena,
    path_raw: *mut pg_sys::varlena,
) -> pg_sys::Datum {
    let res = unsafe {
        pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
            let out = core::str::from_utf8(pth)
                .ok()
                .and_then(|path_str| path::get_text_any_ex(packet, path_str, TRUSTED))
                .map(|s| alloc_pg_varlena_guarded(s.as_bytes()));
            free_if_detoasted(p_det, p_raw);
            out
        })
    };
    unsafe {
        free_if_detoasted(packet_detoasted, packet_raw);
        free_if_detoasted(path_detoasted, path_raw);
        match res {
            Some(d) => return_datum(fcinfo, d),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_op_arrow2_text<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        match located {
            FastLocate::Found(loc) => located_to_text_datum::<TRUSTED>(
                fcinfo, packet, loc, pkt_det, pkt_raw, path_det, path_raw,
            ),
            FastLocate::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_null(fcinfo)
            }
            FastLocate::Fallback => arrow2_text_fallback_cold::<TRUSTED>(
                fcinfo, packet, pkt_det, pkt_raw, path_det, path_raw,
            ),
        }
    }
}

#[inline(always)]
unsafe fn exec_op_arrow2_int<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        let field_num = arg_datum(fcinfo, 1).value() as i32;
        if field_num <= 0 || u64::from(field_num as u32) > MAX_FIELD_NUMBER {
            return return_null(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        if packet.is_empty() {
            free_if_detoasted(pkt_det, pkt_raw);
            return return_null(fcinfo);
        }
        let nums = [field_num as u32];
        match walk_locate::<TRUSTED, false>(packet, 0, &nums) {
            Ok(Some(loc)) => {
                if matches!(
                    loc.wire_type,
                    WIRE_STRING
                        | WIRE_BOOL_FALSE
                        | WIRE_BOOL_TRUE
                        | WIRE_UINT
                        | WIRE_SINT
                        | WIRE_FIXED32
                        | WIRE_FIXED64
                        | WIRE_SFIXED32
                        | WIRE_SFIXED64
                ) {
                    located_to_text_datum::<TRUSTED>(
                        fcinfo,
                        packet,
                        loc,
                        pkt_det,
                        pkt_raw,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                } else {
                    arrow2_int_fallback_cold::<TRUSTED>(fcinfo, packet, field_num, pkt_det, pkt_raw)
                }
            }
            Ok(None) | Err(_) => {
                free_if_detoasted(pkt_det, pkt_raw);
                return_null(fcinfo)
            }
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn arrow2_int_fallback_cold<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
    packet: &[u8],
    field_num: i32,
    pkt_det: *mut pg_sys::varlena,
    pkt_raw: *mut pg_sys::varlena,
) -> pg_sys::Datum {
    let res = unsafe {
        pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            let s = path::get_text_any_by_num_ex(packet, field_num, TRUSTED)?;
            Some(alloc_pg_varlena_guarded(s.as_bytes()))
        })
    };
    unsafe {
        free_if_detoasted(pkt_det, pkt_raw);
        match res {
            Some(d) => return_datum(fcinfo, d),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_op_arrow_int<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        let field_num = arg_datum(fcinfo, 1).value() as i32;
        if field_num <= 0 || u64::from(field_num as u32) > MAX_FIELD_NUMBER {
            return return_null(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        if packet.is_empty() {
            free_if_detoasted(pkt_det, pkt_raw);
            return return_null(fcinfo);
        }
        let nums = [field_num as u32];
        match walk_submsg::<TRUSTED, false>(packet, 0, &nums) {
            Ok(Some(sub)) => {
                let d = alloc_pg_varlena_pof(sub);
                free_if_detoasted(pkt_det, pkt_raw);
                return_datum(fcinfo, d)
            }
            Ok(None) | Err(WalkBail::Malformed) => {
                free_if_detoasted(pkt_det, pkt_raw);
                return_null(fcinfo)
            }
            Err(_) => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    let sub = path::get_submsg_by_num(packet, field_num)?;
                    Some(alloc_pg_varlena_guarded(&sub))
                });
                free_if_detoasted(pkt_det, pkt_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_op_arrow_text<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (path_bytes, path_det, path_raw) = unpack_varlena(arg_datum(fcinfo, 1));

        // Fast zero-copy path when packet contains zero Field #0 blocks and path is numeric.
        let mut stack_nums = [0u32; MAX_CACHED_DEPTH];
        if let Some(depth) = parse_numeric_dot_path_bytes(path_bytes, &mut stack_nums) {
            match walk_submsg::<TRUSTED, true>(packet, 0, &stack_nums[..depth]) {
                Ok(Some(sub)) => {
                    let d = alloc_pg_varlena_pof(sub);
                    free_if_detoasted(pkt_det, pkt_raw);
                    free_if_detoasted(path_det, path_raw);
                    return return_datum(fcinfo, d);
                }
                Ok(None) | Err(WalkBail::Malformed) => {
                    free_if_detoasted(pkt_det, pkt_raw);
                    free_if_detoasted(path_det, path_raw);
                    return return_null(fcinfo);
                }
                Err(_) => {}
            }
        }

        let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
            let path_str = core::str::from_utf8(path_bytes).ok()?;
            let sub = path::get_submsg_with_schema(packet, path_str)?;
            Some(alloc_pg_varlena_guarded(&sub))
        });
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        match res {
            Some(d) => return_datum(fcinfo, d),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_text<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        match located {
            FastLocate::Found(loc) => {
                if loc.wire_type != WIRE_STRING || (!TRUSTED && validate_utf8(loc.payload).is_err())
                {
                    free_if_detoasted(pkt_det, pkt_raw);
                    free_if_detoasted(path_det, path_raw);
                    return return_null(fcinfo);
                }
                let d = alloc_pg_varlena_pof(loc.payload);
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_datum(fcinfo, d)
            }
            FastLocate::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_null(fcinfo)
            }
            FastLocate::Fallback => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                    let out = core::str::from_utf8(pth)
                        .ok()
                        .and_then(|path_str| path::get_text_ex(packet, path_str, TRUSTED))
                        .map(|s| alloc_pg_varlena_guarded(s.as_bytes()));
                    free_if_detoasted(p_det, p_raw);
                    out
                });
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_get_uint<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        let val: Option<u64> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_UINT => decode_varint(loc.payload).map(|(v, _)| v),
                WIRE_FIXED32 => <[u8; 4]>::try_from(loc.payload)
                    .ok()
                    .map(|r| u64::from(u32::from_le_bytes(r))),
                WIRE_FIXED64 => <[u8; 8]>::try_from(loc.payload)
                    .ok()
                    .map(u64::from_le_bytes),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                let out = core::str::from_utf8(pth)
                    .ok()
                    .and_then(|path_str| path::get_uint_ex(packet, path_str, TRUSTED));
                free_if_detoasted(p_det, p_raw);
                out
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        match val {
            Some(u) => match i64::try_from(u) {
                Ok(i) => return_datum(fcinfo, i.into_datum().unwrap()),
                Err(_) => report_u64_overflow(u),
            },
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_int<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        let val: Option<i64> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_SINT => decode_varint(loc.payload).map(|(v, _)| decode_zigzag(v)),
                WIRE_SFIXED32 => <[u8; 4]>::try_from(loc.payload)
                    .ok()
                    .map(|r| i64::from(i32::from_le_bytes(r))),
                WIRE_SFIXED64 => <[u8; 8]>::try_from(loc.payload)
                    .ok()
                    .map(i64::from_le_bytes),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                let out = core::str::from_utf8(pth)
                    .ok()
                    .and_then(|path_str| path::get_int_ex(packet, path_str, TRUSTED));
                free_if_detoasted(p_det, p_raw);
                out
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        match val {
            Some(i) => return_datum(fcinfo, i.into_datum().unwrap()),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_float<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        let val: Option<f64> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_FLOAT32 => <[u8; 4]>::try_from(loc.payload)
                    .ok()
                    .map(|r| f64::from(f32::from_bits(u32::from_le_bytes(r)))),
                WIRE_FLOAT64 => <[u8; 8]>::try_from(loc.payload)
                    .ok()
                    .map(|r| f64::from_bits(u64::from_le_bytes(r))),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                let out = core::str::from_utf8(pth)
                    .ok()
                    .and_then(|path_str| path::get_float_ex(packet, path_str, TRUSTED));
                free_if_detoasted(p_det, p_raw);
                out
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        match val {
            Some(f) => return_datum(fcinfo, f.into_datum().unwrap()),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_bool<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        let val: Option<bool> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_BOOL_FALSE => Some(false),
                WIRE_BOOL_TRUE => Some(true),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                let out = core::str::from_utf8(pth)
                    .ok()
                    .and_then(|path_str| path::get_bool_ex(packet, path_str, TRUSTED));
                free_if_detoasted(p_det, p_raw);
                out
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        match val {
            Some(b) => return_datum(fcinfo, pg_sys::Datum::from(usize::from(b))),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_bytes<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        match located {
            FastLocate::Found(loc) => {
                if loc.wire_type != WIRE_BYTES {
                    free_if_detoasted(pkt_det, pkt_raw);
                    free_if_detoasted(path_det, path_raw);
                    return return_null(fcinfo);
                }
                let d = alloc_pg_varlena_pof(loc.payload);
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_datum(fcinfo, d)
            }
            FastLocate::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_null(fcinfo)
            }
            FastLocate::Fallback => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                    let out = core::str::from_utf8(pth)
                        .ok()
                        .and_then(|path_str| path::get_bytes_ex(packet, path_str, TRUSTED))
                        .map(|b| alloc_pg_varlena_guarded(&b));
                    free_if_detoasted(p_det, p_raw);
                    out
                });
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_get_submsg<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (path_bytes, path_det, path_raw) = unpack_varlena(arg_datum(fcinfo, 1));
        match fast_submsg_cached::<TRUSTED>(fcinfo, packet, path_bytes) {
            FastSubMsg::Found(sub) => {
                let d = alloc_pg_varlena_pof(sub);
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_datum(fcinfo, d)
            }
            FastSubMsg::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                return_null(fcinfo)
            }
            FastSubMsg::Fallback => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    let path_str = core::str::from_utf8(path_bytes).ok()?;
                    let sub = path::get_submsg_ex(packet, path_str, TRUSTED)?;
                    Some(alloc_pg_varlena_guarded(&sub))
                });
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_wire_type<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw) = fast_locate_from_fcinfo::<TRUSTED>(fcinfo, packet);
        let name: Option<&'static str> = match located {
            FastLocate::Found(loc) => wire_type_name(loc.wire_type),
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
                let out = core::str::from_utf8(pth)
                    .ok()
                    .and_then(|path_str| path::get_wire_type_ex(packet, path_str, TRUSTED));
                free_if_detoasted(p_det, p_raw);
                out
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        match name {
            Some(s) => {
                let d = alloc_pg_varlena_pof(s.as_bytes());
                return_datum(fcinfo, d)
            }
            None => return_null(fcinfo),
        }
    }
}

// ============================================================================
// 3-Argument External Field #0 Schema Extractors
// ============================================================================

#[inline(always)]
unsafe fn with_ext_fallback_args<R, F>(fcinfo: pg_sys::FunctionCallInfo, f: F) -> R
where
    F: FnOnce(&str, Option<&[u8]>) -> R,
    R: Default,
{
    unsafe {
        let (pth, p_det, p_raw) = unpack_varlena(arg_datum(fcinfo, 1));
        let (sch_opt, s_det, s_raw) = if arg_is_null(fcinfo, 2) {
            (None, ptr::null_mut(), ptr::null_mut())
        } else {
            let (s, sd, sr) = unpack_varlena(arg_datum(fcinfo, 2));
            ((!s.is_empty()).then_some(s), sd, sr)
        };
        let out = core::str::from_utf8(pth)
            .ok()
            .map(|path_str| f(path_str, sch_opt))
            .unwrap_or_default();
        free_if_detoasted(p_det, p_raw);
        free_if_detoasted(s_det, s_raw);
        out
    }
}

#[inline(always)]
unsafe fn exec_get_text_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_text::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        match located {
            FastLocate::Found(loc) => {
                if loc.wire_type != WIRE_STRING || (!TRUSTED && validate_utf8(loc.payload).is_err())
                {
                    free_if_detoasted(pkt_det, pkt_raw);
                    free_if_detoasted(path_det, path_raw);
                    free_if_detoasted(schema_det, schema_raw);
                    return return_null(fcinfo);
                }
                let d = alloc_pg_varlena_pof(loc.payload);
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                return_datum(fcinfo, d)
            }
            FastLocate::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                return_null(fcinfo)
            }
            FastLocate::Fallback => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    with_ext_fallback_args(fcinfo, |path_str, ext| {
                        path::get_text_with_schema_ex(packet, path_str, ext, TRUSTED)
                            .map(|s| alloc_pg_varlena_guarded(s.as_bytes()))
                    })
                });
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_get_uint_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_uint::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        let val: Option<u64> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_UINT => decode_varint(loc.payload).map(|(v, _)| v),
                WIRE_FIXED32 => <[u8; 4]>::try_from(loc.payload)
                    .ok()
                    .map(|r| u64::from(u32::from_le_bytes(r))),
                WIRE_FIXED64 => <[u8; 8]>::try_from(loc.payload)
                    .ok()
                    .map(u64::from_le_bytes),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                with_ext_fallback_args(fcinfo, |path_str, ext| {
                    path::get_uint_with_schema_ex(packet, path_str, ext, TRUSTED)
                })
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        free_if_detoasted(schema_det, schema_raw);
        match val {
            Some(u) => match i64::try_from(u) {
                Ok(i) => return_datum(fcinfo, i.into_datum().unwrap()),
                Err(_) => report_u64_overflow(u),
            },
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_int_ext<const TRUSTED: bool>(fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_int::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        let val: Option<i64> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_SINT => decode_varint(loc.payload).map(|(v, _)| decode_zigzag(v)),
                WIRE_SFIXED32 => <[u8; 4]>::try_from(loc.payload)
                    .ok()
                    .map(|r| i64::from(i32::from_le_bytes(r))),
                WIRE_SFIXED64 => <[u8; 8]>::try_from(loc.payload)
                    .ok()
                    .map(i64::from_le_bytes),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                with_ext_fallback_args(fcinfo, |path_str, ext| {
                    path::get_int_with_schema_ex(packet, path_str, ext, TRUSTED)
                })
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        free_if_detoasted(schema_det, schema_raw);
        match val {
            Some(i) => return_datum(fcinfo, i.into_datum().unwrap()),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_float_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_float::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        let val: Option<f64> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_FLOAT32 => <[u8; 4]>::try_from(loc.payload)
                    .ok()
                    .map(|r| f64::from(f32::from_bits(u32::from_le_bytes(r)))),
                WIRE_FLOAT64 => <[u8; 8]>::try_from(loc.payload)
                    .ok()
                    .map(|r| f64::from_bits(u64::from_le_bytes(r))),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                with_ext_fallback_args(fcinfo, |path_str, ext| {
                    path::get_float_with_schema_ex(packet, path_str, ext, TRUSTED)
                })
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        free_if_detoasted(schema_det, schema_raw);
        match val {
            Some(f) => return_datum(fcinfo, f.into_datum().unwrap()),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_bool_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_bool::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        let val: Option<bool> = match located {
            FastLocate::Found(loc) => match loc.wire_type {
                WIRE_BOOL_FALSE => Some(false),
                WIRE_BOOL_TRUE => Some(true),
                _ => None,
            },
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                with_ext_fallback_args(fcinfo, |path_str, ext| {
                    path::get_bool_with_schema_ex(packet, path_str, ext, TRUSTED)
                })
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        free_if_detoasted(schema_det, schema_raw);
        match val {
            Some(b) => return_datum(fcinfo, pg_sys::Datum::from(usize::from(b))),
            None => return_null(fcinfo),
        }
    }
}

#[inline(always)]
unsafe fn exec_get_bytes_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_bytes::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        match located {
            FastLocate::Found(loc) => {
                if loc.wire_type != WIRE_BYTES {
                    free_if_detoasted(pkt_det, pkt_raw);
                    free_if_detoasted(path_det, path_raw);
                    free_if_detoasted(schema_det, schema_raw);
                    return return_null(fcinfo);
                }
                let d = alloc_pg_varlena_pof(loc.payload);
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                return_datum(fcinfo, d)
            }
            FastLocate::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                return_null(fcinfo)
            }
            FastLocate::Fallback => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    with_ext_fallback_args(fcinfo, |path_str, ext| {
                        path::get_bytes_with_schema_ex(packet, path_str, ext, TRUSTED)
                            .map(|b| alloc_pg_varlena_guarded(&b))
                    })
                });
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_get_submsg_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_get_submsg::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastSubMsg::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_submsg_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        match located {
            FastSubMsg::Found(sub) => {
                let d = alloc_pg_varlena_pof(sub);
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                return_datum(fcinfo, d)
            }
            FastSubMsg::NotFound => {
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                return_null(fcinfo)
            }
            FastSubMsg::Fallback => {
                let res = pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                    with_ext_fallback_args(fcinfo, |path_str, ext| {
                        path::get_submsg_with_ext_schema_ex(packet, path_str, ext, TRUSTED)
                            .map(|sub| alloc_pg_varlena_guarded(&sub))
                    })
                });
                free_if_detoasted(pkt_det, pkt_raw);
                free_if_detoasted(path_det, path_raw);
                free_if_detoasted(schema_det, schema_raw);
                match res {
                    Some(d) => return_datum(fcinfo, d),
                    None => return_null(fcinfo),
                }
            }
        }
    }
}

#[inline(always)]
unsafe fn exec_wire_type_ext<const TRUSTED: bool>(
    fcinfo: pg_sys::FunctionCallInfo,
) -> pg_sys::Datum {
    unsafe {
        if arg_is_null(fcinfo, 0) || arg_is_null(fcinfo, 1) {
            return return_null(fcinfo);
        }
        let null_schema = arg_is_null(fcinfo, 2);
        if null_schema && !fn_extra_is_ext(fcinfo) {
            return exec_wire_type::<TRUSTED>(fcinfo);
        }
        let (packet, pkt_det, pkt_raw) = unpack_varlena(arg_datum(fcinfo, 0));
        let (located, path_det, path_raw, schema_det, schema_raw) = if null_schema {
            (
                FastLocate::Fallback,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } else {
            fast_locate_ext_from_fcinfo::<TRUSTED>(fcinfo, packet)
        };
        let name: Option<&'static str> = match located {
            FastLocate::Found(loc) => wire_type_name(loc.wire_type),
            FastLocate::NotFound => None,
            FastLocate::Fallback => pg_sys::submodules::panic::pgrx_extern_c_guard(|| {
                with_ext_fallback_args(fcinfo, |path_str, ext| {
                    path::get_wire_type_with_schema_ex(packet, path_str, ext, TRUSTED)
                })
            }),
        };
        free_if_detoasted(pkt_det, pkt_raw);
        free_if_detoasted(path_det, path_raw);
        free_if_detoasted(schema_det, schema_raw);
        match name {
            Some(s) => {
                let d = alloc_pg_varlena_pof(s.as_bytes());
                return_datum(fcinfo, d)
            }
            None => return_null(fcinfo),
        }
    }
}

// ============================================================================
// Exported PostgreSQL V1 Symbols (`pg_finfo_*` + `*_wrapper`)
// ============================================================================

macro_rules! export_pg_v1 {
    ($fn_name:ident, $finfo_name:ident, $exec:ident, $trusted:expr) => {
        #[unsafe(no_mangle)]
        #[doc(hidden)]
        pub extern "C" fn $finfo_name() -> &'static pg_sys::Pg_finfo_record {
            pg_sys::__pgrx_function_info_v1()
        }

        #[unsafe(no_mangle)]
        #[doc(hidden)]
        pub unsafe extern "C-unwind" fn $fn_name(
            fcinfo: pg_sys::FunctionCallInfo,
        ) -> pg_sys::Datum {
            unsafe { $exec::<$trusted>(fcinfo) }
        }
    };
}

// Operator backing functions (->, ->>)
export_pg_v1!(
    omnibuf_op_arrow_int_wrapper,
    pg_finfo_omnibuf_op_arrow_int_wrapper,
    exec_op_arrow_int,
    true
);
export_pg_v1!(
    omnibuf_op_arrow_text_wrapper,
    pg_finfo_omnibuf_op_arrow_text_wrapper,
    exec_op_arrow_text,
    true
);
export_pg_v1!(
    omnibuf_op_arrow2_int_wrapper,
    pg_finfo_omnibuf_op_arrow2_int_wrapper,
    exec_op_arrow2_int,
    true
);
export_pg_v1!(
    omnibuf_op_arrow2_text_wrapper,
    pg_finfo_omnibuf_op_arrow2_text_wrapper,
    exec_op_arrow2_text,
    true
);
export_pg_v1!(
    bytea_op_arrow_int_wrapper,
    pg_finfo_bytea_op_arrow_int_wrapper,
    exec_op_arrow_int,
    false
);
export_pg_v1!(
    bytea_op_arrow_text_wrapper,
    pg_finfo_bytea_op_arrow_text_wrapper,
    exec_op_arrow_text,
    false
);
export_pg_v1!(
    bytea_op_arrow2_int_wrapper,
    pg_finfo_bytea_op_arrow2_int_wrapper,
    exec_op_arrow2_int,
    false
);
export_pg_v1!(
    bytea_op_arrow2_text_wrapper,
    pg_finfo_bytea_op_arrow2_text_wrapper,
    exec_op_arrow2_text,
    false
);

// Typed path extractors (omnibuf & bytea overloads)
export_pg_v1!(
    omnibuf_get_uint_native_wrapper,
    pg_finfo_omnibuf_get_uint_native_wrapper,
    exec_get_uint,
    true
);
export_pg_v1!(
    omnibuf_get_uint_bytea_wrapper,
    pg_finfo_omnibuf_get_uint_bytea_wrapper,
    exec_get_uint,
    false
);
export_pg_v1!(
    omnibuf_get_int_native_wrapper,
    pg_finfo_omnibuf_get_int_native_wrapper,
    exec_get_int,
    true
);
export_pg_v1!(
    omnibuf_get_int_bytea_wrapper,
    pg_finfo_omnibuf_get_int_bytea_wrapper,
    exec_get_int,
    false
);
export_pg_v1!(
    omnibuf_get_float_native_wrapper,
    pg_finfo_omnibuf_get_float_native_wrapper,
    exec_get_float,
    true
);
export_pg_v1!(
    omnibuf_get_float_bytea_wrapper,
    pg_finfo_omnibuf_get_float_bytea_wrapper,
    exec_get_float,
    false
);
export_pg_v1!(
    omnibuf_get_text_native_wrapper,
    pg_finfo_omnibuf_get_text_native_wrapper,
    exec_get_text,
    true
);
export_pg_v1!(
    omnibuf_get_text_bytea_wrapper,
    pg_finfo_omnibuf_get_text_bytea_wrapper,
    exec_get_text,
    false
);
export_pg_v1!(
    omnibuf_get_bytes_native_wrapper,
    pg_finfo_omnibuf_get_bytes_native_wrapper,
    exec_get_bytes,
    true
);
export_pg_v1!(
    omnibuf_get_bytes_bytea_wrapper,
    pg_finfo_omnibuf_get_bytes_bytea_wrapper,
    exec_get_bytes,
    false
);
export_pg_v1!(
    omnibuf_get_bool_native_wrapper,
    pg_finfo_omnibuf_get_bool_native_wrapper,
    exec_get_bool,
    true
);
export_pg_v1!(
    omnibuf_get_bool_bytea_wrapper,
    pg_finfo_omnibuf_get_bool_bytea_wrapper,
    exec_get_bool,
    false
);
export_pg_v1!(
    omnibuf_get_submsg_native_wrapper,
    pg_finfo_omnibuf_get_submsg_native_wrapper,
    exec_get_submsg,
    true
);
export_pg_v1!(
    omnibuf_get_submsg_bytea_wrapper,
    pg_finfo_omnibuf_get_submsg_bytea_wrapper,
    exec_get_submsg,
    false
);
export_pg_v1!(
    omnibuf_wire_type_native_wrapper,
    pg_finfo_omnibuf_wire_type_native_wrapper,
    exec_wire_type,
    true
);
export_pg_v1!(
    omnibuf_wire_type_bytea_wrapper,
    pg_finfo_omnibuf_wire_type_bytea_wrapper,
    exec_wire_type,
    false
);

// 3-arg external Field #0 schema typed path extractors (omnibuf & bytea overloads)
export_pg_v1!(
    omnibuf_get_uint_ext_native_wrapper,
    pg_finfo_omnibuf_get_uint_ext_native_wrapper,
    exec_get_uint_ext,
    true
);
export_pg_v1!(
    omnibuf_get_uint_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_uint_ext_bytea_wrapper,
    exec_get_uint_ext,
    false
);
export_pg_v1!(
    omnibuf_get_int_ext_native_wrapper,
    pg_finfo_omnibuf_get_int_ext_native_wrapper,
    exec_get_int_ext,
    true
);
export_pg_v1!(
    omnibuf_get_int_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_int_ext_bytea_wrapper,
    exec_get_int_ext,
    false
);
export_pg_v1!(
    omnibuf_get_float_ext_native_wrapper,
    pg_finfo_omnibuf_get_float_ext_native_wrapper,
    exec_get_float_ext,
    true
);
export_pg_v1!(
    omnibuf_get_float_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_float_ext_bytea_wrapper,
    exec_get_float_ext,
    false
);
export_pg_v1!(
    omnibuf_get_text_ext_native_wrapper,
    pg_finfo_omnibuf_get_text_ext_native_wrapper,
    exec_get_text_ext,
    true
);
export_pg_v1!(
    omnibuf_get_text_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_text_ext_bytea_wrapper,
    exec_get_text_ext,
    false
);
export_pg_v1!(
    omnibuf_get_bytes_ext_native_wrapper,
    pg_finfo_omnibuf_get_bytes_ext_native_wrapper,
    exec_get_bytes_ext,
    true
);
export_pg_v1!(
    omnibuf_get_bytes_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_bytes_ext_bytea_wrapper,
    exec_get_bytes_ext,
    false
);
export_pg_v1!(
    omnibuf_get_bool_ext_native_wrapper,
    pg_finfo_omnibuf_get_bool_ext_native_wrapper,
    exec_get_bool_ext,
    true
);
export_pg_v1!(
    omnibuf_get_bool_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_bool_ext_bytea_wrapper,
    exec_get_bool_ext,
    false
);
export_pg_v1!(
    omnibuf_get_submsg_ext_native_wrapper,
    pg_finfo_omnibuf_get_submsg_ext_native_wrapper,
    exec_get_submsg_ext,
    true
);
export_pg_v1!(
    omnibuf_get_submsg_ext_bytea_wrapper,
    pg_finfo_omnibuf_get_submsg_ext_bytea_wrapper,
    exec_get_submsg_ext,
    false
);
export_pg_v1!(
    omnibuf_wire_type_ext_native_wrapper,
    pg_finfo_omnibuf_wire_type_ext_native_wrapper,
    exec_wire_type_ext,
    true
);
export_pg_v1!(
    omnibuf_wire_type_ext_bytea_wrapper,
    pg_finfo_omnibuf_wire_type_ext_bytea_wrapper,
    exec_wire_type_ext,
    false
);

// ============================================================================
// SQL Function Registrations
// ============================================================================

extension_sql!(
    r#"
    -- Zero-decode typed path extractors (omnibuf & bytea overloads)
    CREATE FUNCTION omnibuf_get_uint(payload omnibuf, field_path text) RETURNS bigint
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_uint_native_wrapper';

    CREATE FUNCTION omnibuf_get_uint(payload bytea, field_path text) RETURNS bigint
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_uint_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_int(payload omnibuf, field_path text) RETURNS bigint
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_int_native_wrapper';

    CREATE FUNCTION omnibuf_get_int(payload bytea, field_path text) RETURNS bigint
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_int_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_float(payload omnibuf, field_path text) RETURNS double precision
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_float_native_wrapper';

    CREATE FUNCTION omnibuf_get_float(payload bytea, field_path text) RETURNS double precision
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_float_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_text(payload omnibuf, field_path text) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_text_native_wrapper';

    CREATE FUNCTION omnibuf_get_text(payload bytea, field_path text) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_text_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_bytes(payload omnibuf, field_path text) RETURNS bytea
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bytes_native_wrapper';

    CREATE FUNCTION omnibuf_get_bytes(payload bytea, field_path text) RETURNS bytea
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bytes_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_bool(payload omnibuf, field_path text) RETURNS boolean
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bool_native_wrapper';

    CREATE FUNCTION omnibuf_get_bool(payload bytea, field_path text) RETURNS boolean
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bool_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_submsg(payload omnibuf, field_path text) RETURNS omnibuf
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_submsg_native_wrapper';

    CREATE FUNCTION omnibuf_get_submsg(payload bytea, field_path text) RETURNS bytea
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_submsg_bytea_wrapper';

    CREATE FUNCTION omnibuf_wire_type(payload omnibuf, field_path text) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_wire_type_native_wrapper';

    CREATE FUNCTION omnibuf_wire_type(payload bytea, field_path text) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_wire_type_bytea_wrapper';

    -- 3-arg external Field #0 schema typed path extractors (non-STRICT: NULL schema falls back to 2-arg)
    CREATE FUNCTION omnibuf_get_uint(payload omnibuf, field_path text, schema bytea) RETURNS bigint
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_uint_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_uint(payload bytea, field_path text, schema bytea) RETURNS bigint
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_uint_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_int(payload omnibuf, field_path text, schema bytea) RETURNS bigint
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_int_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_int(payload bytea, field_path text, schema bytea) RETURNS bigint
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_int_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_float(payload omnibuf, field_path text, schema bytea) RETURNS double precision
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_float_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_float(payload bytea, field_path text, schema bytea) RETURNS double precision
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_float_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_text(payload omnibuf, field_path text, schema bytea) RETURNS text
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_text_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_text(payload bytea, field_path text, schema bytea) RETURNS text
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_text_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_bytes(payload omnibuf, field_path text, schema bytea) RETURNS bytea
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bytes_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_bytes(payload bytea, field_path text, schema bytea) RETURNS bytea
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bytes_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_bool(payload omnibuf, field_path text, schema bytea) RETURNS boolean
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bool_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_bool(payload bytea, field_path text, schema bytea) RETURNS boolean
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_bool_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_get_submsg(payload omnibuf, field_path text, schema bytea) RETURNS omnibuf
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_submsg_ext_native_wrapper';

    CREATE FUNCTION omnibuf_get_submsg(payload bytea, field_path text, schema bytea) RETURNS bytea
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_get_submsg_ext_bytea_wrapper';

    CREATE FUNCTION omnibuf_wire_type(payload omnibuf, field_path text, schema bytea) RETURNS text
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_wire_type_ext_native_wrapper';

    CREATE FUNCTION omnibuf_wire_type(payload bytea, field_path text, schema bytea) RETURNS text
        IMMUTABLE PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_wire_type_ext_bytea_wrapper';

    -- Operator backing functions (-> and ->>)
    CREATE FUNCTION omnibuf_op_arrow_int(payload omnibuf, field_num integer) RETURNS omnibuf
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_op_arrow_int_wrapper';

    CREATE FUNCTION omnibuf_op_arrow_text(payload omnibuf, field_path text) RETURNS omnibuf
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_op_arrow_text_wrapper';

    CREATE FUNCTION omnibuf_op_arrow2_int(payload omnibuf, field_num integer) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_op_arrow2_int_wrapper';

    CREATE FUNCTION omnibuf_op_arrow2_text(payload omnibuf, field_path text) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'omnibuf_op_arrow2_text_wrapper';

    CREATE FUNCTION bytea_op_arrow_int(payload bytea, field_num integer) RETURNS bytea
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'bytea_op_arrow_int_wrapper';

    CREATE FUNCTION bytea_op_arrow_text(payload bytea, field_path text) RETURNS bytea
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'bytea_op_arrow_text_wrapper';

    CREATE FUNCTION bytea_op_arrow2_int(payload bytea, field_num integer) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'bytea_op_arrow2_int_wrapper';

    CREATE FUNCTION bytea_op_arrow2_text(payload bytea, field_path text) RETURNS text
        IMMUTABLE STRICT PARALLEL SAFE
        LANGUAGE c AS 'MODULE_PATHNAME', 'bytea_op_arrow2_text_wrapper';
    "#,
    name = "omnibuf_fast_extractors",
    requires = ["omnibuf_type"]
);
