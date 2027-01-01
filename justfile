# List available recipes
default:
    @just --list

# Initialize pgrx for a PostgreSQL major version (default: pg17)
init pg="pg17":
    cargo pgrx init --{{pg}}=download

# Build the extension for a PostgreSQL major version
build pg="pg17":
    cargo build --no-default-features --features {{pg}}

# Build the release extension package
package pg="pg17":
    cargo pgrx package --features {{pg}}

# Run the full PostgreSQL integration test suite via pgrx
test pg="pg17":
    cargo pgrx test {{pg}}

# Run the PostgreSQL storage & query benchmark against the local pgrx instance
bench pg="pg17" rows="1000000":
    ./benches/run_bench.sh {{pg}} {{rows}}

# Lint with Clippy warnings denied
lint pg="pg17":
    cargo clippy --no-default-features --features {{pg}} -- -D warnings

# Format Rust code in place
fmt:
    cargo fmt --all

# Check Rust formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Run full CI checks for a PostgreSQL major version
ci pg="pg17": (fmt-check) (lint pg) (test pg)
