#!/usr/bin/env bash
set -euo pipefail

PG_VER="${1:-pg17}"
ROWS="${2:-1000000}"
RUNS=5

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_JSON="${REPO_ROOT}/testdata/benchmarks.json"

cd "${REPO_ROOT}"

PG_MAJOR="${PG_VER#pg}"
PGRX_HOME="${PGRX_HOME:-$HOME/.pgrx}"
PG_CONFIG="$(python3 - "${PGRX_HOME}/config.toml" "${PG_VER}" <<'PY'
import re, sys
path, key = sys.argv[1], sys.argv[2]
with open(path) as f:
    for line in f:
        m = re.match(rf'^\s*{re.escape(key)}\s*=\s*"([^"]+)"', line)
        if m:
            print(m.group(1))
            sys.exit(0)
sys.exit(f"Could not find {key} in {path}")
PY
)"
PG_BIN="$(dirname "${PG_CONFIG}")"
PSQL="${PG_BIN}/psql"
PORT="288${PG_MAJOR}"
DB="omnibuf_bench"

echo "Installing release build of omnibuf extension into ${PG_VER} (${PG_CONFIG})..."
cargo pgrx install --release --pg-config "${PG_CONFIG}" --no-default-features --features "${PG_VER}"

echo "Starting pgrx ${PG_VER} instance..."
cargo pgrx start "${PG_VER}"
trap 'cargo pgrx stop "${PG_VER}" >/dev/null 2>&1 || true' EXIT

"${PSQL}" -h localhost -p "${PORT}" -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS ${DB};"
"${PSQL}" -h localhost -p "${PORT}" -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE ${DB};"

PG_VERSION_STR="$("${PSQL}" -h localhost -p "${PORT}" -d "${DB}" -tAc "SHOW server_version;")"
HAS_PGPROTO="$("${PSQL}" -h localhost -p "${PORT}" -d "${DB}" -tAc "SELECT count(*) FROM pg_available_extensions WHERE name = 'pgproto';")"
echo "Running ${ROWS}-row benchmark on PostgreSQL ${PG_VERSION_STR} (port ${PORT}, pgproto=${HAS_PGPROTO})..."

"${PSQL}" -h localhost -p "${PORT}" -d "${DB}" -v ON_ERROR_STOP=1 <<SQL
CREATE EXTENSION omnibuf;

-- Build 10 distinct full 11-field PeerUpdate templates (one per city) in three representations:
-- 1) omnibuf (compact schema-compiled wire bytes matching PeerUpdate fields 1..11)
-- 2) omnibuf with Field #0 self-describing schema metadata
-- 3) native PostgreSQL jsonb
CREATE UNLOGGED TABLE templates AS
WITH cities(idx, city, region, dc, lat, lon) AS (
    VALUES
        (0, 'FRA', 'eu-central-1', 'FRA-Equinix-FR5',  50.1109::double precision,    8.6821::double precision),
        (1, 'IAD', 'us-east-1',    'IAD-Equinix-DC11', 38.9531::double precision,  -77.4565::double precision),
        (2, 'SJC', 'us-west-1',    'SJC-CoreSite-SV5', 37.3639::double precision, -121.9289::double precision),
        (3, 'NRT', 'ap-northeast-1','NRT-Equinix-TY2', 35.7720::double precision,  140.3929::double precision),
        (4, 'SIN', 'ap-southeast-1','SIN-Equinix-SG3',  1.3644::double precision,  103.9915::double precision),
        (5, 'AMS', 'eu-west-1',    'AMS-NIKHEF-AM7',   52.3105::double precision,    4.7683::double precision),
        (6, 'LHR', 'eu-west-2',    'LHR-Telehouse-THN',51.4700::double precision,   -0.4543::double precision),
        (7, 'SYD', 'ap-southeast-2','SYD-Equinix-SY4', -33.9399::double precision, 151.1753::double precision),
        (8, 'GRU', 'sa-east-1',    'GRU-Equinix-SP4',  -23.4356::double precision, -46.4731::double precision),
        (9, 'ORD', 'us-central-1', 'ORD-Equinix-CH4',  41.9742::double precision,  -87.9073::double precision)
),
base AS (
    SELECT
        idx,
        jsonb_build_object(
            'asn', 64512 + idx,
            'router_id', 'edge-rtr-' || lower(city) || '01.core.backbone.net',
            'active', true,
            'uptime_sec', 1849203 + idx * 1000,
            'rssi_dbm', -62 - idx,
            'cpu_load', 0.42875,
            'tags', jsonb_build_array('tier1', 'ebgp', region, 'ixp-' || lower(city)),
            'prefixes', jsonb_build_array(167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040),
            'location', jsonb_build_object(
                'region', region,
                'datacenter', dc,
                'city', city,
                'rack', 42,
                'latitude', lat,
                'longitude', lon
            ),
            'neighbors', jsonb_build_array(
                jsonb_build_object('peer_asn', 3356, 'router', 'ae0.' || lower(city) || '1.level3.net', 'latency_us', 850, 'established', true),
                jsonb_build_object('peer_asn', 1299, 'router', 'ffm-b5-link.telia.net', 'latency_us', 920, 'established', true),
                jsonb_build_object('peer_asn', 174,  'router', 'be2040.ccr41.atlas.cogentco.com', 'latency_us', 1120, 'established', true),
                jsonb_build_object('peer_asn', 2914, 'router', 'ae-12.r24.de.bb.gin.ntt.net', 'latency_us', 980, 'established', false)
            ),
            'sequence', 9876543210 + idx
        ) AS jb,
        jsonb_build_object(
            'field_1', 64512 + idx,
            'field_2', 'edge-rtr-' || lower(city) || '01.core.backbone.net',
            'field_3', true,
            'field_4', 1849203 + idx * 1000,
            'field_5', -62 - idx,
            'field_6', 0.42875,
            'field_7', jsonb_build_array('tier1', 'ebgp', region, 'ixp-' || lower(city)),
            'field_8', jsonb_build_array(167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040),
            'field_9', jsonb_build_object(
                'field_1', region,
                'field_2', dc,
                'field_3', city,
                'field_4', 42,
                'field_5', lat,
                'field_6', lon
            ),
            'field_10', jsonb_build_array(
                jsonb_build_object('field_1', 3356, 'field_2', 'ae0.' || lower(city) || '1.level3.net', 'field_3', 850, 'field_4', true),
                jsonb_build_object('field_1', 1299, 'field_2', 'ffm-b5-link.telia.net', 'field_3', 920, 'field_4', true),
                jsonb_build_object('field_1', 174,  'field_2', 'be2040.ccr41.atlas.cogentco.com', 'field_3', 1120, 'field_4', true),
                jsonb_build_object('field_1', 2914, 'field_2', 'ae-12.r24.de.bb.gin.ntt.net', 'field_3', 980, 'field_4', false)
            ),
            'field_11', 9876543210 + idx
        ) AS jb_num
    FROM cities
)
SELECT
    idx,
    jb,
    omnibuf_from_json(jb_num, false) AS ob_compact,
    omnibuf_from_json(jb, true) AS ob_field0
FROM base;

CREATE TABLE bench_omnibuf (id int NOT NULL, payload omnibuf NOT NULL);
CREATE TABLE bench_omnibuf_f0 (id int NOT NULL, payload omnibuf NOT NULL);
CREATE TABLE bench_schemas (id smallint PRIMARY KEY, meta bytea NOT NULL);
CREATE TABLE bench_omnibuf_split (id int NOT NULL, schema_id smallint NOT NULL, payload omnibuf NOT NULL);
CREATE TABLE bench_jsonb (id int NOT NULL, payload jsonb NOT NULL);

INSERT INTO bench_schemas
SELECT 1::smallint, omnibuf_extract_schema(ob_field0)
FROM templates
LIMIT 1;

INSERT INTO bench_omnibuf
SELECT g, t.ob_compact
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

INSERT INTO bench_omnibuf_f0
SELECT g, t.ob_field0
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

INSERT INTO bench_omnibuf_split
SELECT g, 1::smallint, omnibuf_strip_schema(t.ob_field0)
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

INSERT INTO bench_jsonb
SELECT g, t.jb
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

VACUUM ANALYZE bench_omnibuf;
VACUUM ANALYZE bench_omnibuf_f0;
VACUUM ANALYZE bench_schemas;
VACUUM ANALYZE bench_omnibuf_split;
VACUUM ANALYZE bench_jsonb;
SQL

python3 - "${PSQL}" "${PORT}" "${DB}" "${ROWS}" "${RUNS}" "${PG_VERSION_STR}" "${OUT_JSON}" "${HAS_PGPROTO}" <<'PY'
import json
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

psql, port, db, rows_s, runs_s, pg_ver, out_path, has_pgproto_s = sys.argv[1:]
rows = int(rows_s)
runs = int(runs_s)
has_pgproto = int(has_pgproto_s) > 0

PEER_PROTO = """syntax = "proto3";
package omnibuf.bench;

message Location {
  string region = 1;
  string datacenter = 2;
  string city = 3;
  uint32 rack = 4;
  float latitude = 5;
  float longitude = 6;
}

message Neighbor {
  uint32 peer_asn = 1;
  string router = 2;
  uint32 latency_us = 3;
  bool established = 4;
}

message PeerUpdate {
  uint32 asn = 1;
  string router_id = 2;
  bool active = 3;
  uint64 uptime_sec = 4;
  sint32 rssi_dbm = 5;
  double cpu_load = 6;
  repeated string tags = 7;
  repeated uint32 prefixes = 8;
  Location location = 9;
  repeated Neighbor neighbors = 10;
  uint64 sequence = 11;
}
"""

def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)

def _pb_zigzag32(n: int) -> int:
    return (n << 1) ^ (n >> 31) if n >= 0 else ((-n) << 1) - 1

def _pb_ld(field: int, data: bytes) -> bytes:
    return _pb_varint((field << 3) | 2) + _pb_varint(len(data)) + data

def encode_peer_protobuf(idx: int, city: str, region: str, dc: str, lat: float, lon: float) -> bytes:
    c_low = city.lower()
    loc = (
        _pb_ld(1, region.encode("utf-8"))
        + _pb_ld(2, dc.encode("utf-8"))
        + _pb_ld(3, city.encode("utf-8"))
        + _pb_varint((4 << 3) | 0) + _pb_varint(42)
        + _pb_varint((5 << 3) | 5) + struct.pack("<f", lat)
        + _pb_varint((6 << 3) | 5) + struct.pack("<f", lon)
    )
    nbrs = [
        (3356, f"ae0.{c_low}1.level3.net".encode("utf-8"), 850, True),
        (1299, b"ffm-b5-link.telia.net", 920, True),
        (174, b"be2040.ccr41.atlas.cogentco.com", 1120, True),
        (2914, b"ae-12.r24.de.bb.gin.ntt.net", 980, False),
    ]
    out = bytearray()
    out += _pb_varint((1 << 3) | 0) + _pb_varint(64512 + idx)
    out += _pb_ld(2, f"edge-rtr-{c_low}01.core.backbone.net".encode("utf-8"))
    out += _pb_varint((3 << 3) | 0) + _pb_varint(1)
    out += _pb_varint((4 << 3) | 0) + _pb_varint(1849203 + idx * 1000)
    out += _pb_varint((5 << 3) | 0) + _pb_varint(_pb_zigzag32(-62 - idx))
    out += _pb_varint((6 << 3) | 1) + struct.pack("<d", 0.42875)
    for t in (b"tier1", b"ebgp", region.encode("utf-8"), f"ixp-{c_low}".encode("utf-8")):
        out += _pb_ld(7, t)
    packed = b"".join(
        _pb_varint(p)
        for p in (167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040)
    )
    out += _pb_ld(8, packed)
    out += _pb_ld(9, loc)
    for asn, rtr, lat_us, est in nbrs:
        nb = (
            _pb_varint((1 << 3) | 0) + _pb_varint(asn)
            + _pb_ld(2, rtr)
            + _pb_varint((3 << 3) | 0) + _pb_varint(lat_us)
        )
        if est:
            nb += _pb_varint((4 << 3) | 0) + _pb_varint(1)
        out += _pb_ld(10, nb)
    out += _pb_varint((11 << 3) | 0) + _pb_varint(9876543210 + idx)
    return bytes(out)

def run_sql(*statements):
    cmd = [psql, "-h", "localhost", "-p", port, "-d", db, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-tA"]
    for stmt in statements:
        cmd.extend(["-c", stmt])
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return res.stdout.strip()

def measure_query(sql, parallel=False):
    setup = [] if parallel else ["SET max_parallel_workers_per_gather = 0;"]
    # Warm up shared buffers / OS page cache
    run_sql(*setup, sql)
    times = []
    for _ in range(runs):
        raw = run_sql(*setup, f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}")
        plan = json.loads(raw)[0]
        times.append(float(plan["Execution Time"]))
    return {
        "median_ms": round(statistics.median(times), 2),
        "min_ms": round(min(times), 2),
        "max_ms": round(max(times), 2),
        "samples_ms": [round(t, 2) for t in times],
    }

pgproto_enabled = False
if has_pgproto and shutil.which("protoc"):
    cities = [
        (0, "FRA", "eu-central-1", "FRA-Equinix-FR5", 50.1109, 8.6821),
        (1, "IAD", "us-east-1", "IAD-Equinix-DC11", 38.9531, -77.4565),
        (2, "SJC", "us-west-1", "SJC-CoreSite-SV5", 37.3639, -121.9289),
        (3, "NRT", "ap-northeast-1", "NRT-Equinix-TY2", 35.7720, 140.3929),
        (4, "SIN", "ap-southeast-1", "SIN-Equinix-SG3", 1.3644, 103.9915),
        (5, "AMS", "eu-west-1", "AMS-NIKHEF-AM7", 52.3105, 4.7683),
        (6, "LHR", "eu-west-2", "LHR-Telehouse-THN", 51.4700, -0.4543),
        (7, "SYD", "ap-southeast-2", "SYD-Equinix-SY4", -33.9399, 151.1753),
        (8, "GRU", "sa-east-1", "GRU-Equinix-SP4", -23.4356, -46.4731),
        (9, "ORD", "us-central-1", "ORD-Equinix-CH4", 41.9742, -87.9073),
    ]
    with tempfile.TemporaryDirectory(prefix="pgproto_fds_") as td:
        proto_file = Path(td) / "peer_update.proto"
        fds_file = Path(td) / "peer_update.fds"
        proto_file.write_text(PEER_PROTO, encoding="utf-8")
        subprocess.run(
            ["protoc", f"-I{td}", f"--descriptor_set_out={fds_file}", str(proto_file)],
            check=True,
        )
        fds_hex = fds_file.read_bytes().hex()

    values_sql = ", ".join(
        f"({idx}, '\\x{encode_peer_protobuf(idx, city, region, dc, lat, lon).hex()}'::protobuf)"
        for idx, city, region, dc, lat, lon in cities
    )
    run_sql(
        "CREATE EXTENSION pgproto;",
        f"INSERT INTO pb_schemas (name, data) VALUES ('peer_update.proto', decode('{fds_hex}', 'hex'));",
        f"CREATE UNLOGGED TABLE pb_templates (idx int NOT NULL, payload protobuf NOT NULL);",
        f"INSERT INTO pb_templates VALUES {values_sql};",
        "CREATE TABLE bench_pgproto (id int NOT NULL, payload protobuf NOT NULL);",
        f"INSERT INTO bench_pgproto SELECT g, t.payload FROM generate_series(1, {rows}) AS g JOIN pb_templates t ON t.idx = (g % 10);",
        "VACUUM ANALYZE bench_pgproto;",
    )
    pgproto_enabled = True

sizes = {}
tables = ["bench_omnibuf", "bench_omnibuf_f0", "bench_omnibuf_split", "bench_jsonb"]
if pgproto_enabled:
    tables.append("bench_pgproto")
for tbl in tables:
    total = int(run_sql(f"SELECT pg_total_relation_size('{tbl}');"))
    heap = int(run_sql(f"SELECT pg_relation_size('{tbl}');"))
    avg_datum = float(run_sql(f"SELECT round(avg(pg_column_size(payload)), 2) FROM {tbl};"))
    sizes[tbl] = {
        "total_relation_bytes": total,
        "heap_bytes": heap,
        "avg_payload_bytes": avg_datum,
    }

schemas_total = int(run_sql("SELECT pg_total_relation_size('bench_schemas');"))
schemas_heap = int(run_sql("SELECT pg_relation_size('bench_schemas');"))
schema_meta_bytes = int(run_sql("SELECT octet_length(meta) FROM bench_schemas LIMIT 1;"))
sizes["bench_omnibuf_split"]["total_relation_bytes"] += schemas_total
sizes["bench_omnibuf_split"]["heap_bytes"] += schemas_heap
sizes["bench_omnibuf_split"]["schema_table_bytes"] = schemas_total
sizes["bench_omnibuf_split"]["schema_meta_bytes"] = schema_meta_bytes

# Verify exact match counts across all query forms
c_ob = int(run_sql("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA';"))
c_f0_named = int(run_sql("SELECT count(*) FROM bench_omnibuf_f0 WHERE (payload ->> 'location.city') = 'FRA';"))
c_split = int(run_sql("SELECT count(*) FROM bench_omnibuf_split e JOIN bench_schemas s ON s.id = e.schema_id WHERE omnibuf_get_text(e.payload, 'location.city', s.meta) = 'FRA';"))
c_jb = int(run_sql("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA';"))
assert c_ob == c_f0_named == c_split == c_jb == rows // 10, f"Mismatch: {c_ob}, {c_f0_named}, {c_split}, {c_jb}"
if pgproto_enabled:
    c_pb = int(run_sql("SELECT count(*) FROM bench_pgproto WHERE (payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[]) = 'FRA';"))
    assert c_pb == rows // 10, f"pgproto count mismatch: {c_pb}"

# Sequential scan (single-worker)
q_ob_seq = measure_query("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA'", parallel=False)
q_f0_named_seq = measure_query("SELECT count(*) FROM bench_omnibuf_f0 WHERE (payload ->> 'location.city') = 'FRA'", parallel=False)
q_split_seq = measure_query("SELECT count(*) FROM bench_omnibuf_split e JOIN bench_schemas s ON s.id = e.schema_id WHERE omnibuf_get_text(e.payload, 'location.city', s.meta) = 'FRA'", parallel=False)
q_jb_seq = measure_query("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA'", parallel=False)
q_pb_seq = measure_query("SELECT count(*) FROM bench_pgproto WHERE (payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[]) = 'FRA'", parallel=False) if pgproto_enabled else None

# Parallel sequential scan
q_ob_par = measure_query("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA'", parallel=True)
q_f0_par = measure_query("SELECT count(*) FROM bench_omnibuf_f0 WHERE (payload ->> 'location.city') = 'FRA'", parallel=True)
q_split_par = measure_query("SELECT count(*) FROM bench_omnibuf_split e JOIN bench_schemas s ON s.id = e.schema_id WHERE omnibuf_get_text(e.payload, 'location.city', s.meta) = 'FRA'", parallel=True)
q_jb_par = measure_query("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA'", parallel=True)
q_pb_par = measure_query("SELECT count(*) FROM bench_pgproto WHERE (payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[]) = 'FRA'", parallel=True) if pgproto_enabled else None

# GROUP BY city (single-worker & parallel)
g_ob_seq = measure_query("SELECT (payload ->> '9.3') AS city, count(*) FROM bench_omnibuf GROUP BY 1 ORDER BY 1", parallel=False)
g_f0_seq = measure_query("SELECT (payload ->> 'location.city') AS city, count(*) FROM bench_omnibuf_f0 GROUP BY 1 ORDER BY 1", parallel=False)
g_split_seq = measure_query("SELECT omnibuf_get_text(e.payload, 'location.city', s.meta) AS city, count(*) FROM bench_omnibuf_split e JOIN bench_schemas s ON s.id = e.schema_id GROUP BY 1 ORDER BY 1", parallel=False)
g_jb_seq = measure_query("SELECT (payload -> 'location' ->> 'city') AS city, count(*) FROM bench_jsonb GROUP BY 1 ORDER BY 1", parallel=False)
g_pb_seq = measure_query("SELECT (payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[]) AS city, count(*) FROM bench_pgproto GROUP BY 1 ORDER BY 1", parallel=False) if pgproto_enabled else None

g_ob_par = measure_query("SELECT (payload ->> '9.3') AS city, count(*) FROM bench_omnibuf GROUP BY 1 ORDER BY 1", parallel=True)
g_split_par = measure_query("SELECT omnibuf_get_text(e.payload, 'location.city', s.meta) AS city, count(*) FROM bench_omnibuf_split e JOIN bench_schemas s ON s.id = e.schema_id GROUP BY 1 ORDER BY 1", parallel=True)
g_jb_par = measure_query("SELECT (payload -> 'location' ->> 'city') AS city, count(*) FROM bench_jsonb GROUP BY 1 ORDER BY 1", parallel=True)
g_pb_par = measure_query("SELECT (payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[]) AS city, count(*) FROM bench_pgproto GROUP BY 1 ORDER BY 1", parallel=True) if pgproto_enabled else None

# Expression index creation & indexed query comparison
run_sql("CREATE INDEX idx_bench_omnibuf_city ON bench_omnibuf ((payload ->> '9.3')); ANALYZE bench_omnibuf;")
run_sql("CREATE INDEX idx_bench_jsonb_city ON bench_jsonb ((payload -> 'location' ->> 'city')); ANALYZE bench_jsonb;")
if pgproto_enabled:
    run_sql("CREATE INDEX idx_bench_pgproto_city ON bench_pgproto ((payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[])); ANALYZE bench_pgproto;")

q_ob_idx = measure_query("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA'", parallel=False)
q_jb_idx = measure_query("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA'", parallel=False)
q_pb_idx = measure_query("SELECT count(*) FROM bench_pgproto WHERE (payload #>> '{omnibuf.bench.PeerUpdate,location,city}'::text[]) = 'FRA'", parallel=False) if pgproto_enabled else None

idx_size_ob = int(run_sql("SELECT pg_relation_size('idx_bench_omnibuf_city');"))
idx_size_jb = int(run_sql("SELECT pg_relation_size('idx_bench_jsonb_city');"))
idx_size_pb = int(run_sql("SELECT pg_relation_size('idx_bench_pgproto_city');")) if pgproto_enabled else None

storage_out = {
    "omnibuf_compact": sizes["bench_omnibuf"],
    "omnibuf_field0": sizes["bench_omnibuf_f0"],
    "omnibuf_split": sizes["bench_omnibuf_split"],
    "jsonb": sizes["bench_jsonb"],
    "savings_vs_jsonb": {
        "omnibuf_compact_relation_ratio": round(
            sizes["bench_omnibuf"]["total_relation_bytes"] / sizes["bench_jsonb"]["total_relation_bytes"], 3
        ),
        "omnibuf_compact_payload_ratio": round(
            sizes["bench_omnibuf"]["avg_payload_bytes"] / sizes["bench_jsonb"]["avg_payload_bytes"], 3
        ),
        "omnibuf_field0_relation_ratio": round(
            sizes["bench_omnibuf_f0"]["total_relation_bytes"] / sizes["bench_jsonb"]["total_relation_bytes"], 3
        ),
        "omnibuf_split_relation_ratio": round(
            sizes["bench_omnibuf_split"]["total_relation_bytes"] / sizes["bench_jsonb"]["total_relation_bytes"], 3
        ),
    },
    "expression_index_bytes": {
        "omnibuf": idx_size_ob,
        "jsonb": idx_size_jb,
    },
}
if pgproto_enabled:
    storage_out["pgproto"] = sizes["bench_pgproto"]
    storage_out["expression_index_bytes"]["pgproto"] = idx_size_pb

queries_out = {
    "seq_scan_single_worker": {
        "omnibuf_compact_numeric_path": q_ob_seq,
        "omnibuf_field0_named_path": q_f0_named_seq,
        "omnibuf_split_named_path": q_split_seq,
        "jsonb_nested_extract": q_jb_seq,
        "omnibuf_compact_speedup_vs_jsonb": round(q_jb_seq["median_ms"] / q_ob_seq["median_ms"], 2),
    },
    "seq_scan_parallel": {
        "omnibuf_compact_numeric_path": q_ob_par,
        "omnibuf_field0_named_path": q_f0_par,
        "omnibuf_split_named_path": q_split_par,
        "jsonb_nested_extract": q_jb_par,
        "omnibuf_compact_speedup_vs_jsonb": round(q_jb_par["median_ms"] / q_ob_par["median_ms"], 2),
    },
    "group_by_single_worker": {
        "omnibuf_compact_numeric_path": g_ob_seq,
        "omnibuf_field0_named_path": g_f0_seq,
        "omnibuf_split_named_path": g_split_seq,
        "jsonb_nested_extract": g_jb_seq,
        "omnibuf_compact_speedup_vs_jsonb": round(g_jb_seq["median_ms"] / g_ob_seq["median_ms"], 2),
    },
    "group_by_parallel": {
        "omnibuf_compact_numeric_path": g_ob_par,
        "omnibuf_split_named_path": g_split_par,
        "jsonb_nested_extract": g_jb_par,
        "omnibuf_compact_speedup_vs_jsonb": round(g_jb_par["median_ms"] / g_ob_par["median_ms"], 2),
    },
    "expression_index_scan": {
        "omnibuf_compact": q_ob_idx,
        "jsonb": q_jb_idx,
    },
}
if pgproto_enabled:
    queries_out["seq_scan_single_worker"]["pgproto_protobuf"] = q_pb_seq
    queries_out["seq_scan_single_worker"]["omnibuf_compact_speedup_vs_pgproto"] = round(q_pb_seq["median_ms"] / q_ob_seq["median_ms"], 2)
    queries_out["seq_scan_parallel"]["pgproto_protobuf"] = q_pb_par
    queries_out["seq_scan_parallel"]["omnibuf_compact_speedup_vs_pgproto"] = round(q_pb_par["median_ms"] / q_ob_par["median_ms"], 2)
    queries_out["group_by_single_worker"]["pgproto_protobuf"] = g_pb_seq
    queries_out["group_by_single_worker"]["omnibuf_compact_speedup_vs_pgproto"] = round(g_pb_seq["median_ms"] / g_ob_seq["median_ms"], 2)
    queries_out["group_by_parallel"]["pgproto_protobuf"] = g_pb_par
    queries_out["group_by_parallel"]["omnibuf_compact_speedup_vs_pgproto"] = round(g_pb_par["median_ms"] / g_ob_par["median_ms"], 2)
    queries_out["expression_index_scan"]["pgproto_protobuf"] = q_pb_idx

results = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "environment": {
        "postgresql_version": pg_ver,
        "os": platform.system(),
        "arch": platform.machine(),
        "rows": rows,
        "matched_rows": c_ob,
        "runs_per_query": runs,
        "pgproto_included": pgproto_enabled,
    },
    "storage": storage_out,
    "queries": queries_out,
}

with open(out_path, "w") as f:
    json.dump(results, f, indent=2)
    f.write("\n")

print(json.dumps(results, indent=2))
PY

"${PSQL}" -h localhost -p "${PORT}" -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS ${DB};"
echo "Wrote verified benchmark results to ${OUT_JSON}"
