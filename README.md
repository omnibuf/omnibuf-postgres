# omnibuf-postgres

PostgreSQL extension (`CREATE EXTENSION omnibuf;`) for the [OmniBuf v1](https://omnibuf.com/spec/v1) binary serialization format.

Built with Rust and [`pgrx`](https://github.com/pgcentralfoundation/pgrx) on top of the conformance-verified `omnibuf` crate (`default-features = false`). Supports PostgreSQL 15, 16, 17, 18, and 19.

## Highlights

- **Native `omnibuf` varlena type:** Stores raw validated OmniBuf v1 wire bytes with zero framing overhead and full PostgreSQL TOAST compression/external storage. Rejects corrupt wire bytes on `omnibuf_in`, `omnibuf_recv`, and `bytea::omnibuf` casts.
- **Zero-decode path extraction:** Numeric dot-paths (`'9.3'`) and array paths (`'{9,3}'`) hop Prefix-Varint headers in O(1) per field without allocating or parsing Field #0. Named paths (`'location.city'`) resolve lazily against Field #0 `SchemaMeta`.
- **Shared SQL Contract on `omnibuf` and `bytea`:** Every `omnibuf_*` scalar, splicing, and inspection function has both `omnibuf` and `bytea` overloads. Query existing `bytea` columns directly or migrate to the validated `omnibuf` column type.
- **Ergonomic operators and indexing:** Provides `->`, `->>`, `#>>`, B-tree and Hash operator classes, and `IMMUTABLE STRICT PARALLEL SAFE` functions for expression indexes and parallel scans.
- **In-place wire splicing:** `omnibuf_splice_*` rewrites top-level fields while copying untouched fields, unknown fields, and Field #0 metadata verbatim.

## Quick Start

```sql
CREATE EXTENSION omnibuf;

CREATE TABLE peer_events (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    payload omnibuf NOT NULL
);

-- Insert directly from JSON text (encodes with Field #0) or jsonb cast
INSERT INTO peer_events (payload) VALUES
    ('{"asn": 64512, "router_id": "edge-fra-01", "active": true, "location": {"city": "FRA", "lat": 50.1109}}'::omnibuf),
    ('{"asn": 64513, "router_id": "edge-iad-02", "active": false, "location": {"city": "IAD", "lat": 38.9531}}'::jsonb::omnibuf);

-- Extract nested fields by Field #0 name or numeric wire field number
SELECT
    omnibuf_get_uint(payload, 'asn') AS asn,
    payload ->> 'location.city'      AS city,
    payload #>> '{location,lat}'     AS lat,
    payload -> 'location' ->> 'city' AS chained_city
FROM peer_events;

-- Expression index on a nested wire field
CREATE INDEX idx_peer_events_city ON peer_events ((payload ->> 'location.city'));

-- Update a single top-level field in place without decoding untouched fields
UPDATE peer_events
SET payload = omnibuf_splice_bool(payload, 1, false)
WHERE id = 1;

-- Inspect every top-level field as a table
SELECT field_num, name, wire_type, value
FROM peer_events, LATERAL omnibuf_each(payload)
WHERE id = 1;
```

## Native Type & Casts

The `omnibuf` data type stores raw OmniBuf v1 wire bytes in a standard `STORAGE = extended` PostgreSQL `varlena`.

- **Text input (`omnibuf_in`):** Accepts PostgreSQL hex (`'\x...'::omnibuf`), a JSON object (`'{"city":"FRA"}'::omnibuf`, encoded with Field #0 enabled), or an empty string (`''::omnibuf`) for an empty message.
- **Text output (`omnibuf_out`):** Emits canonical PostgreSQL hex (`\x...`) for lossless `pg_dump` and `COPY` round-tripping.
- **Binary protocol (`omnibuf_recv` / `omnibuf_send`):** Validates incoming OmniBuf v1 bytes and transmits raw wire bytes verbatim.
- **Casts:**
  - `omnibuf::bytea` (assignment)
  - `bytea::omnibuf` (explicit, validates wire structure + UTF-8 + depth + Field #0)
  - `omnibuf::jsonb` (assignment, blind-decodes with Field #0 names or `field_<N>`)
  - `jsonb::omnibuf` (assignment, encodes with Field #0 enabled)
- **Indexing:** Built-in `=`, `<>`, `<`, `<=`, `>`, `>=` operators plus default `btree` and `hash` operator classes enable `DISTINCT`, `GROUP BY`, `ORDER BY`, and column indexes.

## SQL Reference

All read, validation, and splicing functions are marked `IMMUTABLE STRICT PARALLEL SAFE` and accept either `omnibuf` or `bytea`.

### Core Functions

| Function | Returns | Notes |
| --- | --- | --- |
| `omnibuf_valid(payload)` | `boolean` | Full v1 structural, UTF-8, depth (`<= 32`), and Field #0 validation. Never throws on corrupt `bytea`. |
| `omnibuf_to_json(payload)` | `jsonb` | Blind decode using Field #0 names when present, otherwise `field_<N>`. |
| `omnibuf_from_json(jsonb[, self_describing])` | `omnibuf` | Encodes a JSON object into OmniBuf v1 wire bytes. `self_describing` defaults to `true`. |
| `omnibuf_from_json_text(text[, self_describing])` | `omnibuf` | Same encoder accepting `text` JSON input directly. |
| `omnibuf_get_uint(payload, path)` | `bigint` | Zero-decode lookup for `WireUint`, `WireFixed32`, `WireFixed64`. Errors if value exceeds `bigint` max (`9223372036854775807`); use `->>` or `omnibuf_to_json` for full `uint64`. |
| `omnibuf_get_int(payload, path)` | `bigint` | Zero-decode lookup for `WireSint`, `WireSfixed32`, `WireSfixed64`. |
| `omnibuf_get_float(payload, path)` | `double precision` | Zero-decode lookup for `WireFloat32` and `WireFloat64`. |
| `omnibuf_get_text(payload, path)` | `text` | Zero-decode lookup for UTF-8 `WireString`. |
| `omnibuf_get_bytes(payload, path)` | `bytea` | Zero-decode lookup for `WireBytes`. |
| `omnibuf_get_bool(payload, path)` | `boolean` | Zero-decode lookup for `WireBoolFalse` / `WireBoolTrue`. |
| `omnibuf_get_submsg(payload, path)` | `omnibuf` / `bytea` | Returns raw nested `WireSubMsg` bytes verbatim without decoding inner fields. |
| `omnibuf_wire_type(payload, path)` | `text` | Returns canonical wire type name (`uint`, `sint`, `bool`, `fixed32`, `fixed64`, `sfixed32`, `sfixed64`, `float32`, `float64`, `string`, `bytes`, `submsg`, `array`, `map`, `extended`) or `NULL`. |
| `omnibuf_schema(payload)` | `jsonb` | Extracts Field #0 `SchemaMeta` (`type_name`, `fields`, `children`) as `jsonb`, or `NULL` when absent. |
| `omnibuf_each(payload)` | `SETOF (field_num int, name text, wire_type text, value jsonb)` | Emits one row per top-level data field (excluding Field #0). |

### Splicing Functions

Top-level in-place wire rewriters preserve untouched fields, unknown fields, and Field #0 verbatim, deduplicate repeated tags, and strip cleared fields.

- `omnibuf_splice_int(payload, field_num, bigint)` (`WireSint`)
- `omnibuf_splice_uint(payload, field_num, bigint)` (`WireUint`, non-negative)
- `omnibuf_splice_text(payload, field_num, text)` (`WireString`)
- `omnibuf_splice_bool(payload, field_num, boolean)` (`WireBoolTrue` / `WireBoolFalse`)
- `omnibuf_splice_float(payload, field_num, double precision)` (`WireFloat64`)
- `omnibuf_splice_clear(payload, field_num)` (removes all occurrences of `field_num`)

### Operators

Available on both `omnibuf` and `bytea`:

| Operator | Return Type | Behavior |
| --- | --- | --- |
| `payload -> int` | `omnibuf` / `bytea` | Extracts a top-level `WireSubMsg` by field number. Returns `NULL` for absent or non-submessage fields. |
| `payload -> text` | `omnibuf` / `bytea` | Extracts a `WireSubMsg` by dot-path (`'9'`, `'location'`). Propagates child Field #0 metadata so chained `payload -> 'location' ->> 'city'` resolves names. Returns `NULL` for absent or non-submessage fields. |
| `payload ->> int` | `text` | Extracts a top-level field as text via zero-decode lookup. |
| `payload ->> text` | `text` | Extracts a dot-path (`'9.3'` or `'location.city'`) as text. Strings avoid JSON encoding; containers render as JSON. |
| `payload #>> text[]` | `text` | Path array extraction (`'{9,3}'` or `'{location,city}'`) matching PostgreSQL `jsonb`. |

## Benchmarks

Measured on PostgreSQL 17.12 (`Darwin arm64`) across **1,000,000 `PeerUpdate` rows** (100,000 matching rows for `city = 'FRA'`, median of 5 warm runs, `--release` build). Full results live in [`testdata/benchmarks.json`](testdata/benchmarks.json).

### Storage Size (1,000,000 Rows, Full 11-Field `PeerUpdate`)

| Column Representation | Total Relation Size | Avg Payload / Row | vs `jsonb` |
| --- | --- | --- | --- |
| `omnibuf` (compact) | **372.2 MiB** (`390,242,304 B`) | **348.2 B** | **66.7% smaller relation** (3.0x smaller) |
| `omnibuf` (with Field #0) | **601.2 MiB** (`630,366,208 B`) | **580.2 B** | **46.2% smaller relation** |
| `jsonb` | 1,116.4 MiB (`1,170,653,184 B`) | 1,044.0 B | baseline |

### Query Latency (`SELECT count(*) ... WHERE city = 'FRA'`)

| Query Mode | `omnibuf` (`->> '9.3'`) | `jsonb` (`-> 'location' ->> 'city'`) | Speedup |
| --- | --- | --- | --- |
| Sequential scan (1 worker) | **288.32 ms** | 550.79 ms | **1.91x** |
| Parallel sequential scan | **104.00 ms** | 197.28 ms | **1.90x** |
| Expression index scan | **22.44 ms** | 37.01 ms | **1.65x** |

Named path lookups on self-describing Field #0 rows (`payload ->> 'location.city'`) use a zero-allocation streaming scan directly over Field #0 bytes and finish in `538.03 ms` single-worker, faster than `jsonb`.

## Building & Testing

Prebuilt release tarballs ship for Linux (`linux-amd64` for PostgreSQL 15–18 and `linux-arm64` for PostgreSQL 17). On macOS, build and install from source with `cargo pgrx install` so the extension matches your local Homebrew, Postgres.app, or Nix PostgreSQL installation paths.

Toolchain versions are pinned in [`mise.toml`](mise.toml) (`rust`, `cargo:cargo-pgrx`, `just`).

```bash
# Install toolchains
mise install

# Initialize pgrx for PostgreSQL 17 (on macOS without Homebrew ICU, add --configure-flag=--without-icu)
just init pg17

# Run all 16 PostgreSQL integration tests
just test pg17

# Run Clippy and formatting checks
just fmt-check
just lint pg17

# Reproduce the 1,000,000-row benchmark
just bench pg17 1000000

# Build release package artifacts
just package pg17
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
