//! Benchmarks for ECMQV key exchange operations.

use criterion::{Criterion};
use ecmqv_rs::{
    CurveParameters, EphemeralOnly, EphemeralStatic, KeyExchange,
    KdfParams, SharedInfo, HashFunction, StaticKey,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

// Use a deterministic RNG for reproducibility in benchmarks
fn deterministic_rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(42)
}

// Shared parameters for all benchmarks
const SHARED_INFO: SharedInfo = SharedInfo {
    id_a: b"alice",
    id_b: b"bob",
    other_data: b"bench",
};

const KDF_PARAMS: KdfParams = KdfParams {
    hash_fn: HashFunction::Sha256,
    output_len: 32,
    label: None,
    salt: None,
};

/// Add ephemeral-only benchmarks for a given curve to a Criterion group
fn add_ephemeral_only_bench(c: &mut Criterion, curve: CurveParameters, curve_name: &str) {
    let mut group = c.benchmark_group(format!("ephemeral_only/{}", curve_name));
    group.sample_size(100);

    group.bench_function("handshake", |b| {
        b.iter_with_setup(
            || {
                let mut rng = deterministic_rng();
                let (alice_eph, alice_pub) =
                    EphemeralOnly::generate_ephemeral(&mut rng, &curve).unwrap();
                let (bob_eph, bob_pub) =
                    EphemeralOnly::generate_ephemeral(&mut rng, &curve).unwrap();
                (alice_eph, alice_pub, bob_eph, bob_pub)
            },
            |(alice_eph, alice_pub, bob_eph, bob_pub)| {
                let alice = EphemeralOnly::new(alice_eph, curve);
                let bob = EphemeralOnly::new(bob_eph, curve);
                let _alice_secret = alice
                    .agree(&bob_pub, None, &SHARED_INFO, KDF_PARAMS.clone())
                    .unwrap();
                let _bob_secret = bob
                    .agree(&alice_pub, None, &SHARED_INFO, KDF_PARAMS.clone())
                    .unwrap();
            },
        );
    });
    group.finish();
}

/// Add ephemeral-static benchmarks for a given curve to a Criterion group
fn add_ephemeral_static_bench(c: &mut Criterion, curve: CurveParameters, curve_name: &str) {
    let mut group = c.benchmark_group(format!("ephemeral_static/{}", curve_name));
    group.sample_size(100);

    group.bench_function("handshake", |b| {
        b.iter_with_setup(
            || {
                let mut rng = deterministic_rng();
                let alice_static_seed = [42u8; 32];
                let bob_static_seed = [43u8; 32];
                let alice_static =
                    StaticKey::from_seed(&alice_static_seed, &mut rng, curve).unwrap();
                let bob_static = StaticKey::from_seed(&bob_static_seed, &mut rng, curve).unwrap();
                let alice_static_pub = alice_static.public();
                let bob_static_pub = bob_static.public();

                let (alice_eph, alice_eph_pub) =
                    EphemeralStatic::generate_ephemeral(&mut rng, &curve).unwrap();
                let (bob_eph, bob_eph_pub) =
                    EphemeralStatic::generate_ephemeral(&mut rng, &curve).unwrap();

                (
                    alice_eph,
                    alice_static,
                    bob_eph,
                    bob_static,
                    alice_eph_pub,
                    bob_eph_pub,
                    alice_static_pub,
                    bob_static_pub,
                )
            },
            |(
                alice_eph,
                alice_static,
                bob_eph,
                bob_static,
                alice_eph_pub,
                bob_eph_pub,
                alice_static_pub,
                bob_static_pub,
            )| {
                let alice = EphemeralStatic::new(alice_eph, alice_static, curve).unwrap();
                let bob = EphemeralStatic::new(bob_eph, bob_static, curve).unwrap();
                let _alice_secret = alice
                    .agree(
                        &bob_eph_pub,
                        Some(&bob_static_pub),
                        &SHARED_INFO,
                        KDF_PARAMS.clone(),
                    )
                    .unwrap();
                let _bob_secret = bob
                    .agree(
                        &alice_eph_pub,
                        Some(&alice_static_pub),
                        &SHARED_INFO,
                        KDF_PARAMS.clone(),
                    )
                    .unwrap();
            },
        );
    });
    group.finish();
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();

    // Curve25519 (always available if default features)
    #[cfg(feature = "curve25519")]
    {
        add_ephemeral_only_bench(&mut criterion, CurveParameters::Curve25519, "Curve25519");
        add_ephemeral_static_bench(&mut criterion, CurveParameters::Curve25519, "Curve25519");
    }

    #[cfg(feature = "secp256k1")]
    {
        add_ephemeral_only_bench(&mut criterion, CurveParameters::Secp256k1, "Secp256k1");
        add_ephemeral_static_bench(&mut criterion, CurveParameters::Secp256k1, "Secp256k1");
    }

    #[cfg(feature = "secp256r1")]
    {
        add_ephemeral_only_bench(&mut criterion, CurveParameters::Secp256r1, "Secp256r1");
        add_ephemeral_static_bench(&mut criterion, CurveParameters::Secp256r1, "Secp256r1");
    }

    #[cfg(feature = "curve448")]
    {
        add_ephemeral_only_bench(&mut criterion, CurveParameters::Curve448, "Curve448");
        add_ephemeral_static_bench(&mut criterion, CurveParameters::Curve448, "Curve448");
    }

    #[cfg(feature = "p384")]
    {
        add_ephemeral_only_bench(&mut criterion, CurveParameters::Secp384r1, "P-384");
        add_ephemeral_static_bench(&mut criterion, CurveParameters::Secp384r1, "P-384");
    }

    #[cfg(feature = "p521")]
    {
        add_ephemeral_only_bench(&mut criterion, CurveParameters::Secp521r1, "P-521");
        add_ephemeral_static_bench(&mut criterion, CurveParameters::Secp521r1, "P-521");
    }

    criterion.final_summary();
}