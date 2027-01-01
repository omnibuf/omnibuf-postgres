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
echo "Running ${ROWS}-row benchmark on PostgreSQL ${PG_VERSION_STR} (port ${PORT})..."

"${PSQL}" -h localhost -p "${PORT}" -d "${DB}" -v ON_ERROR_STOP=1 <<SQL
CREATE EXTENSION omnibuf;

-- Build 10 distinct PeerUpdate templates (one per city) in three representations:
-- 1) omnibuf (compact schema-compiled wire bytes: field 1=asn, 2=router_id, 3=active, 5=rssi_dbm, 9=location{1=lat,2=lon,3=city})
-- 2) omnibuf with Field #0 self-describing schema metadata
-- 3) native PostgreSQL jsonb
CREATE UNLOGGED TABLE templates AS
WITH cities(idx, city, lat, lon) AS (
    VALUES
        (0, 'FRA', 50.1109::double precision,   8.6821::double precision),
        (1, 'IAD', 38.9531::double precision, -77.4565::double precision),
        (2, 'SJC', 37.3639::double precision,-121.9289::double precision),
        (3, 'NRT', 35.7720::double precision, 140.3929::double precision),
        (4, 'SIN',  1.3644::double precision, 103.9915::double precision),
        (5, 'AMS', 52.3105::double precision,   4.7683::double precision),
        (6, 'LHR', 51.4700::double precision,  -0.4543::double precision),
        (7, 'SYD',-33.9399::double precision, 151.1753::double precision),
        (8, 'GRU',-23.4356::double precision, -46.4731::double precision),
        (9, 'ORD', 41.9742::double precision, -87.9073::double precision)
)
SELECT
    idx,
    jsonb_build_object(
        'asn', 64512 + idx,
        'router_id', 'edge-' || lower(city) || '-01',
        'active', (idx % 2 = 0),
        'rssi_dbm', -50 - idx,
        'location', jsonb_build_object('lat', lat, 'lon', lon, 'city', city)
    ) AS jb,
    omnibuf_from_json(
        jsonb_build_object(
            'field_1', 64512 + idx,
            'field_2', 'edge-' || lower(city) || '-01',
            'field_3', (idx % 2 = 0),
            'field_5', -50 - idx,
            'field_9', jsonb_build_object('field_1', lat, 'field_2', lon, 'field_3', city)
        ),
        false
    ) AS ob_compact,
    omnibuf_from_json(
        jsonb_build_object(
            'asn', 64512 + idx,
            'router_id', 'edge-' || lower(city) || '-01',
            'active', (idx % 2 = 0),
            'rssi_dbm', -50 - idx,
            'location', jsonb_build_object('lat', lat, 'lon', lon, 'city', city)
        ),
        true
    ) AS ob_field0
FROM cities;

CREATE TABLE bench_omnibuf (id int NOT NULL, payload omnibuf NOT NULL);
CREATE TABLE bench_omnibuf_f0 (id int NOT NULL, payload omnibuf NOT NULL);
CREATE TABLE bench_jsonb (id int NOT NULL, payload jsonb NOT NULL);

INSERT INTO bench_omnibuf
SELECT g, t.ob_compact
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

INSERT INTO bench_omnibuf_f0
SELECT g, t.ob_field0
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

INSERT INTO bench_jsonb
SELECT g, t.jb
FROM generate_series(1, ${ROWS}) AS g
JOIN templates t ON t.idx = (g % 10);

VACUUM ANALYZE bench_omnibuf;
VACUUM ANALYZE bench_omnibuf_f0;
VACUUM ANALYZE bench_jsonb;
SQL

python3 - "${PSQL}" "${PORT}" "${DB}" "${ROWS}" "${RUNS}" "${PG_VERSION_STR}" "${OUT_JSON}" <<'PY'
import json
import platform
import statistics
import subprocess
import sys
from datetime import datetime, timezone

psql, port, db, rows_s, runs_s, pg_ver, out_path = sys.argv[1:]
rows = int(rows_s)
runs = int(runs_s)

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

sizes = {}
for tbl in ("bench_omnibuf", "bench_omnibuf_f0", "bench_jsonb"):
    total = int(run_sql(f"SELECT pg_total_relation_size('{tbl}');"))
    heap = int(run_sql(f"SELECT pg_relation_size('{tbl}');"))
    avg_datum = float(run_sql(f"SELECT round(avg(pg_column_size(payload)), 2) FROM {tbl};"))
    sizes[tbl] = {
        "total_relation_bytes": total,
        "heap_bytes": heap,
        "avg_payload_bytes": avg_datum,
    }

# Verify exact match counts across all query forms
c_ob = int(run_sql("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA';"))
c_f0_named = int(run_sql("SELECT count(*) FROM bench_omnibuf_f0 WHERE (payload ->> 'location.city') = 'FRA';"))
c_jb = int(run_sql("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA';"))
assert c_ob == c_f0_named == c_jb == rows // 10, f"Mismatch: {c_ob}, {c_f0_named}, {c_jb}"

# Sequential scan (single-worker for deterministic apples-to-apples CPU + I/O comparison)
q_ob_seq = measure_query("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA'", parallel=False)
q_f0_named_seq = measure_query("SELECT count(*) FROM bench_omnibuf_f0 WHERE (payload ->> 'location.city') = 'FRA'", parallel=False)
q_jb_seq = measure_query("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA'", parallel=False)

# Parallel sequential scan (validating PARALLEL SAFE execution)
q_ob_par = measure_query("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA'", parallel=True)
q_jb_par = measure_query("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA'", parallel=True)

# Expression index creation & indexed query comparison
run_sql("CREATE INDEX idx_bench_omnibuf_city ON bench_omnibuf ((payload ->> '9.3')); ANALYZE bench_omnibuf;")
run_sql("CREATE INDEX idx_bench_jsonb_city ON bench_jsonb ((payload -> 'location' ->> 'city')); ANALYZE bench_jsonb;")

q_ob_idx = measure_query("SELECT count(*) FROM bench_omnibuf WHERE (payload ->> '9.3') = 'FRA'", parallel=False)
q_jb_idx = measure_query("SELECT count(*) FROM bench_jsonb WHERE (payload -> 'location' ->> 'city') = 'FRA'", parallel=False)

idx_size_ob = int(run_sql("SELECT pg_relation_size('idx_bench_omnibuf_city');"))
idx_size_jb = int(run_sql("SELECT pg_relation_size('idx_bench_jsonb_city');"))

results = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "environment": {
        "postgresql_version": pg_ver,
        "os": platform.system(),
        "arch": platform.machine(),
        "rows": rows,
        "matched_rows": c_ob,
        "runs_per_query": runs,
    },
    "storage": {
        "omnibuf_compact": sizes["bench_omnibuf"],
        "omnibuf_field0": sizes["bench_omnibuf_f0"],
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
        },
        "expression_index_bytes": {
            "omnibuf": idx_size_ob,
            "jsonb": idx_size_jb,
        },
    },
    "queries": {
        "seq_scan_single_worker": {
            "omnibuf_compact_numeric_path": q_ob_seq,
            "omnibuf_field0_named_path": q_f0_named_seq,
            "jsonb_nested_extract": q_jb_seq,
            "omnibuf_compact_speedup_vs_jsonb": round(q_jb_seq["median_ms"] / q_ob_seq["median_ms"], 2),
        },
        "seq_scan_parallel": {
            "omnibuf_compact_numeric_path": q_ob_par,
            "jsonb_nested_extract": q_jb_par,
            "omnibuf_compact_speedup_vs_jsonb": round(q_jb_par["median_ms"] / q_ob_par["median_ms"], 2),
        },
        "expression_index_scan": {
            "omnibuf_compact": q_ob_idx,
            "jsonb": q_jb_idx,
        },
    },
}

with open(out_path, "w") as f:
    json.dump(results, f, indent=2)
    f.write("\n")

print(json.dumps(results, indent=2))
PY

"${PSQL}" -h localhost -p "${PORT}" -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS ${DB};"
echo "Wrote verified benchmark results to ${OUT_JSON}"
