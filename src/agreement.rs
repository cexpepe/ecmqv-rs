//! Core ECMQV shared point computation.

#![allow(non_snake_case, unreachable_patterns, unused_variables, unused_imports)]

use crate::error::AgreementError;
use crate::key::{EphemeralKey, PublicKey, StaticKey};
use crate::params::CurveParameters;
use alloc::vec::Vec;

// Conditionally import curve‑specific items and the Curve trait
#[cfg(feature = "curve25519")]
use curve25519_dalek::traits::Identity;
#[cfg(feature = "curve25519")]
use crate::params::Curve25519;
#[cfg(any(feature = "curve25519", feature = "secp256k1", feature = "secp256r1", feature = "curve448", feature = "p384", feature = "p521"))]
use crate::params::Curve; // required for trait method calls

#[cfg(feature = "secp256k1")]
use crate::params::Secp256k1;

#[cfg(feature = "secp256r1")]
use crate::params::Secp256r1;

#[cfg(feature = "curve448")]
use crate::params::Curve448;

#[cfg(feature = "p384")]
use crate::params::Secp384r1;

#[cfg(feature = "p521")]
use crate::params::Secp521r1;

/// Compute the shared ECMQV point (raw elliptic curve point) from key material.
pub fn compute_shared_point(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
    curve: &CurveParameters,
) -> Result<Vec<u8>, AgreementError> {
    // Verify all keys belong to the same curve
    if own_eph.curve_id() != curve.curve_id() {
        return Err(AgreementError::ParameterMismatch);
    }
    if let Some(s) = own_static {
        if s.curve_id() != curve.curve_id() {
            return Err(AgreementError::ParameterMismatch);
        }
    }
    if peer_eph.curve_id() != curve.curve_id() {
        return Err(AgreementError::ParameterMismatch);
    }
    if let Some(p) = peer_static {
        if p.curve_id() != curve.curve_id() {
            return Err(AgreementError::ParameterMismatch);
        }
    }

    // Dispatch to concrete curve implementation
    match curve {
        #[cfg(feature = "curve25519")]
        CurveParameters::Curve25519 => {
            compute_curve25519(own_eph, own_static, peer_eph, peer_static)
        }
        #[cfg(feature = "secp256k1")]
        CurveParameters::Secp256k1 => {
            compute_secp256k1(own_eph, own_static, peer_eph, peer_static)
        }
        #[cfg(feature = "secp256r1")]
        CurveParameters::Secp256r1 => {
            compute_secp256r1(own_eph, own_static, peer_eph, peer_static)
        }
        #[cfg(feature = "curve448")]
        CurveParameters::Curve448 => {
            compute_curve448(own_eph, own_static, peer_eph, peer_static)
        }
        #[cfg(feature = "p384")]
        CurveParameters::Secp384r1 => {
            compute_secp384r1(own_eph, own_static, peer_eph, peer_static)
        }
        #[cfg(feature = "p521")]
        CurveParameters::Secp521r1 => {
            compute_secp521r1(own_eph, own_static, peer_eph, peer_static)
        }
        _ => Err(AgreementError::UnsupportedCurve),
    }
}

#[cfg(feature = "curve25519")]
// Curve25519 implementation.
fn compute_curve25519(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
) -> Result<Vec<u8>, AgreementError> {
    use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
    use crate::params::Curve25519 as C;
    let (r, R) = match own_eph {
        EphemeralKey::Curve25519(inner) => (inner.secret(), inner.public()),
        _ => unreachable!(),
    };
    let (s, _S) = match own_static {
        Some(StaticKey::Curve25519(inner)) => (Some(inner.secret()), Some(inner.public())),
        Some(_) => unreachable!(),
        None => (None, None),
    };
    let Y = match peer_eph {
        PublicKey::Curve25519(point) => point,
        _ => unreachable!(),
    };
    let B = match peer_static {
        Some(PublicKey::Curve25519(point)) => Some(point),
        Some(_) => unreachable!(),
        None => None,
    };

    let r_bar = C::associate_value(R);
    let zero = Scalar::from(0u64);
    let s_val = s.cloned().unwrap_or(zero);
    let t = *r + r_bar * s_val;

    let y_bar = C::associate_value(Y);
    let b_point = match B {
        Some(b) => *b,
        None => EdwardsPoint::identity(),
    };
    let peer_combined = C::add_points(Y, &C::mul_scalar(&b_point, &y_bar));

    let h = Scalar::from(C::cofactor());
    let scalar = h * t;
    let K = C::mul_scalar(&peer_combined, &scalar);

    if C::is_identity(&K) {
        return Err(AgreementError::SharedPointIsIdentity);
    }

    Ok(C::public_key_to_bytes(&K))
}

#[cfg(feature = "secp256k1")]
fn compute_secp256k1(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
) -> Result<Vec<u8>, AgreementError> {
    use k256::{AffinePoint, Scalar};
    use crate::params::Secp256k1 as C;

    let (r, R) = match own_eph {
        EphemeralKey::Secp256k1(inner) => (inner.secret(), inner.public()),
        _ => unreachable!(),
    };
    let (s, _S) = match own_static {
        Some(StaticKey::Secp256k1(inner)) => (Some(inner.secret()), Some(inner.public())),
        Some(_) => unreachable!(),
        None => (None, None),
    };
    let Y = match peer_eph {
        PublicKey::Secp256k1(point) => point,
        _ => unreachable!(),
    };
    let B = match peer_static {
        Some(PublicKey::Secp256k1(point)) => Some(point),
        Some(_) => unreachable!(),
        None => None,
    };

    let r_bar = C::associate_value(R);
    let zero = Scalar::from(0u64);
    let s_val = s.cloned().unwrap_or(zero);
    let t = *r + r_bar * s_val;

    let y_bar = C::associate_value(Y);
    let b_point = match B {
        Some(b) => *b,
        None => AffinePoint::IDENTITY,
    };
    let peer_combined = C::add_points(Y, &C::mul_scalar(&b_point, &y_bar));

    let h = Scalar::from(C::cofactor());
    let scalar = h * t;
    let K = C::mul_scalar(&peer_combined, &scalar);

    if C::is_identity(&K) {
        return Err(AgreementError::SharedPointIsIdentity);
    }

    Ok(C::public_key_to_bytes(&K))
}

#[cfg(feature = "secp256r1")]
fn compute_secp256r1(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
) -> Result<Vec<u8>, AgreementError> {
    use p256::{AffinePoint, Scalar};
    use crate::params::Secp256r1 as C;

    let (r, R) = match own_eph {
        EphemeralKey::Secp256r1(inner) => (inner.secret(), inner.public()),
        _ => unreachable!(),
    };
    let (s, _S) = match own_static {
        Some(StaticKey::Secp256r1(inner)) => (Some(inner.secret()), Some(inner.public())),
        Some(_) => unreachable!(),
        None => (None, None),
    };
    let Y = match peer_eph {
        PublicKey::Secp256r1(point) => point,
        _ => unreachable!(),
    };
    let B = match peer_static {
        Some(PublicKey::Secp256r1(point)) => Some(point),
        Some(_) => unreachable!(),
        None => None,
    };

    let r_bar = C::associate_value(R);
    let zero = Scalar::from(0u64);
    let s_val = s.cloned().unwrap_or(zero);
    let t = *r + r_bar * s_val;

    let y_bar = C::associate_value(Y);
    let b_point = match B {
        Some(b) => *b,
        None => AffinePoint::IDENTITY,
    };
    let peer_combined = C::add_points(Y, &C::mul_scalar(&b_point, &y_bar));

    let h = Scalar::from(C::cofactor());
    let scalar = h * t;
    let K = C::mul_scalar(&peer_combined, &scalar);

    if C::is_identity(&K) {
        return Err(AgreementError::SharedPointIsIdentity);
    }

    Ok(C::public_key_to_bytes(&K))
}

#[cfg(feature = "curve448")]
// Curve448 (Edwards448) implementation.
fn compute_curve448(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
) -> Result<Vec<u8>, AgreementError> {
    use ed448_goldilocks_plus::{EdwardsPoint, Scalar};
    use crate::params::Curve448 as C;

    let (r, R) = match own_eph {
        EphemeralKey::Curve448(inner) => (inner.secret(), inner.public()),
        _ => unreachable!(),
    };
    let (s, _S) = match own_static {
        Some(StaticKey::Curve448(inner)) => (Some(inner.secret()), Some(inner.public())),
        Some(_) => unreachable!(),
        None => (None, None),
    };
    let Y = match peer_eph {
        PublicKey::Curve448(point) => point,
        _ => unreachable!(),
    };
    let B = match peer_static {
        Some(PublicKey::Curve448(point)) => Some(point),
        Some(_) => unreachable!(),
        None => None,
    };

    let r_bar = C::associate_value(R);
    let zero = C::zero_scalar();
    let s_val = s.cloned().unwrap_or(zero);
    let t = *r + r_bar * s_val;

    let y_bar = C::associate_value(Y);
    let b_point = match B {
        Some(b) => *b,
        None => C::identity_point(),
    };
    let peer_combined = C::add_points(Y, &C::mul_scalar(&b_point, &y_bar));

    let h = C::cofactor_scalar();
    let scalar = h * t;
    let K = C::mul_scalar(&peer_combined, &scalar);

    if C::is_identity(&K) {
        return Err(AgreementError::SharedPointIsIdentity);
    }

    Ok(C::public_key_to_bytes(&K))
}

#[cfg(feature = "p384")]
// secp384r1 implementation.
fn compute_secp384r1(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
) -> Result<Vec<u8>, AgreementError> {
    use p384::{AffinePoint, Scalar};
    use crate::params::Secp384r1 as C;

    let (r, R) = match own_eph {
        EphemeralKey::Secp384r1(inner) => (inner.secret(), inner.public()),
        _ => unreachable!(),
    };
    let (s, _S) = match own_static {
        Some(StaticKey::Secp384r1(inner)) => (Some(inner.secret()), Some(inner.public())),
        Some(_) => unreachable!(),
        None => (None, None),
    };
    let Y = match peer_eph {
        PublicKey::Secp384r1(point) => point,
        _ => unreachable!(),
    };
    let B = match peer_static {
        Some(PublicKey::Secp384r1(point)) => Some(point),
        Some(_) => unreachable!(),
        None => None,
    };

    let r_bar = C::associate_value(R);
    let zero = Scalar::from(0u64);
    let s_val = s.cloned().unwrap_or(zero);
    let t = *r + r_bar * s_val;

    let y_bar = C::associate_value(Y);
    let b_point = match B {
        Some(b) => *b,
        None => AffinePoint::IDENTITY,
    };
    let peer_combined = C::add_points(Y, &C::mul_scalar(&b_point, &y_bar));

    let h = Scalar::from(C::cofactor());
    let scalar = h * t;
    let K = C::mul_scalar(&peer_combined, &scalar);

    if C::is_identity(&K) {
        return Err(AgreementError::SharedPointIsIdentity);
    }

    Ok(C::public_key_to_bytes(&K))
}

#[cfg(feature = "p521")]
// secp521r1 implementation.
fn compute_secp521r1(
    own_eph: &EphemeralKey,
    own_static: Option<&StaticKey>,
    peer_eph: &PublicKey,
    peer_static: Option<&PublicKey>,
) -> Result<Vec<u8>, AgreementError> {
    use p521::{AffinePoint, Scalar};
    use crate::params::Secp521r1 as C;

    let (r, R) = match own_eph {
        EphemeralKey::Secp521r1(inner) => (inner.secret(), inner.public()),
        _ => unreachable!(),
    };
    let (s, _S) = match own_static {
        Some(StaticKey::Secp521r1(inner)) => (Some(inner.secret()), Some(inner.public())),
        Some(_) => unreachable!(),
        None => (None, None),
    };
    let Y = match peer_eph {
        PublicKey::Secp521r1(point) => point,
        _ => unreachable!(),
    };
    let B = match peer_static {
        Some(PublicKey::Secp521r1(point)) => Some(point),
        Some(_) => unreachable!(),
        None => None,
    };

    let r_bar = C::associate_value(R);
    let zero = Scalar::from(0u64);
    let s_val = s.cloned().unwrap_or(zero);
    let t = *r + r_bar * s_val;

    let y_bar = C::associate_value(Y);
    let b_point = match B {
        Some(b) => *b,
        None => AffinePoint::IDENTITY,
    };
    let peer_combined = C::add_points(Y, &C::mul_scalar(&b_point, &y_bar));

    let h = Scalar::from(C::cofactor());
    let scalar = h * t;
    let K = C::mul_scalar(&peer_combined, &scalar);

    if C::is_identity(&K) {
        return Err(AgreementError::SharedPointIsIdentity);
    }

    Ok(C::public_key_to_bytes(&K))
}