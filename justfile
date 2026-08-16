fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --workspace --all-targets --all-features

modal-test:
    cd providers/modal && uv run --group dev pytest

vm-test:
    cargo test -p cloudeck-vm-provider --all-targets

vast-test:
    cargo test -p cloudeck-vast-provider --all-targets

smoke:
    ./scripts/smoke.sh

wasm:
    worker-build crates/cloudeck-worker --release --out-dir ../../build

dashboard-install:
    pnpm --dir dashboard install

dashboard-check:
    pnpm --dir dashboard check
    pnpm --dir dashboard lint
    pnpm --dir dashboard test:unit
    pnpm --dir dashboard build

dashboard-test:
    pnpm --dir dashboard test:e2e

dashboard:
    pnpm --dir dashboard dev --host

dashboard-deploy:
    pnpm --dir dashboard deploy

check: fmt clippy test modal-test vm-test vast-test wasm dashboard-check

dev:
    npx wrangler@4.120.1 dev

dev-all:
    cd dashboard && pnpm exec concurrently --kill-others-on-fail --names api,ui "cd .. && npx wrangler@4.120.1 dev" "pnpm dev"

deploy:
    npx wrangler@4.120.1 deploy
