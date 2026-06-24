#!/bin/bash
set -e

echo "========================================="
echo "Testing ecmqv-rs with all features"
echo "========================================="

echo "1. Compilation checks..."
cargo check --all-features
cargo check --no-default-features --features "alloc,curve25519,curve448,p384,p521,sha2"

echo "2. Testing each curve individually..."
cargo test --features secp256k1
cargo test --features secp256r1
cargo test --features curve448
cargo test --features p384
cargo test --features p521

echo "3. Testing curve combinations..."
cargo test --features "curve448,p384"
cargo test --features "curve448,p384,p521"
cargo test --features "secp256k1,secp256r1,curve448,p384,p521"

echo "4. Testing all features..."
cargo test --all-features

echo "5. Testing no_std environments..."
cargo test --no-default-features --features "alloc,curve25519,sha2"
cargo test --no-default-features --features "alloc,curve448,p384,p521,sha2"

echo "6. Testing documentation examples..."
cargo test --doc --all-features

echo "7. Testing async features..."
cargo test --features "async,curve25519"
cargo test --features "async,curve448,p384,p521"

echo "8. Compiling benchmarks..."
cargo bench --no-run --all-features

echo "========================================="
echo "All tests passed successfully!"
echo "========================================="
