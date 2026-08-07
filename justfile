fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --workspace --all-targets --all-features

wasm:
    worker-build crates/cloudeck-worker --release --out-dir ../../build

check: fmt clippy test wasm

dev:
    npx wrangler dev

deploy:
    npx wrangler deploy

