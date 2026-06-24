//! Elliptic curve domain parameters.

#![allow(unreachable_patterns)]
#![allow(deprecated)]

use alloc::vec::Vec;
use core::fmt::Debug;
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, CtOption};
use zeroize::Zeroize;

use crate::error::AgreementError;

// -----------------------------------------------------------------------------
// Curve-specific type imports
// -----------------------------------------------------------------------------

#[cfg(feature = "curve25519")]
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar as DalekScalar,
    traits::{IsIdentity, Identity},
};

#[cfg(feature = "secp256k1")]
use k256::{
    AffinePoint as K256Affine,
    ProjectivePoint as K256Projective,
    Scalar as K256Scalar,
    FieldBytes as K256FieldBytes,
};

#[cfg(feature = "secp256r1")]
use p256::{
    AffinePoint as P256Affine,
    ProjectivePoint as P256Projective,
    Scalar as P256Scalar,
    FieldBytes as P256FieldBytes,
};

#[cfg(feature = "p384")]
use p384::{
    AffinePoint as P384Affine,
    Scalar as P384Scalar,
    NistP384,
    FieldBytes as P384FieldBytes,
};

#[cfg(feature = "p521")]
use p521::{
    AffinePoint as P521Affine,
    Scalar as P521Scalar,
    NistP521,
    FieldBytes as P521FieldBytes,
};

#[cfg(feature = "curve448")]
use ed448_goldilocks_plus::{
    EdwardsPoint as Edwards448Point,
    Scalar as Dalek448Scalar,
    CompressedEdwardsY as CompressedEdwards448,
};

// -----------------------------------------------------------------------------
// Common elliptic-curve traits imports (unified to avoid duplicates)
// -----------------------------------------------------------------------------

// Traits needed by multiple curves: Encoding (for to_be_bytes), sec1 traits, PrimeField.
// These are needed for secp256k1, secp256r1, p384, and p521.
#[cfg(any(
    feature = "secp256k1",
    feature = "secp256r1",
    feature = "p384",
    feature = "p521"
))]
use elliptic_curve::{
    bigint::Encoding,
    sec1::{FromEncodedPoint, ToEncodedPoint},
    PrimeField,
};

// U256 and GroupEncoding are only needed for secp256k1 and secp256r1.
#[cfg(any(feature = "secp256k1", feature = "secp256r1"))]
use elliptic_curve::{
    bigint::U256,
    group::GroupEncoding,
};

// Group trait is needed for p384 and p521 to use ProjectivePoint::generator().
#[cfg(any(feature = "p384", feature = "p521"))]
use elliptic_curve::Group;

// curve448 uses fully qualified paths for Group, so no import needed here.

// -----------------------------------------------------------------------------
// Curve trait
// -----------------------------------------------------------------------------

/// Core trait defining the elliptic curve arithmetic required by ECMQV.
pub trait Curve: Debug + Send + Sync + Clone + Copy + 'static {
    /// Type representing a field element (integer modulo the field prime).
    type FieldElement: Clone + Copy + Debug;
    /// Type representing a scalar (secret exponent) in the curve's scalar field.
    type Scalar: Clone + Copy + Debug + PartialEq + Eq + Zeroize;
    /// Type representing an affine point (public key) on the curve.
    type PublicKey: Clone + Copy + Debug + PartialEq + Eq;

    /// Returns the curve identifier.
    fn curve_id() -> CurveId;
    /// Returns the field size in bits.
    fn field_bits() -> usize;
    /// Returns half the field size, rounded up (used for association value computation).
    fn half_len() -> usize {
        (Self::field_bits() + 1) / 2
    }
    /// Returns the cofactor (h) of the curve.
    fn cofactor() -> u32;
    /// Returns the order (n) of the curve's prime-order subgroup.
    fn order() -> Self::Scalar;
    /// Generates a random scalar in the range [1, n-1].
    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar;
    /// Converts a big-endian byte array to a scalar, returning `None` if the value is not in the field.
    fn scalar_from_be_bytes(bytes: &[u8; 32]) -> CtOption<Self::Scalar>;
    /// Serializes a scalar to big-endian bytes.
    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8>;
    /// Computes the association value `\bar{x}` for a public key (used in ECMQV).
    fn associate_value(point: &Self::PublicKey) -> Self::Scalar;
    /// Scalar multiplication by the curve's base point.
    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey;
    /// Scalar multiplication of a point by a scalar.
    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey;
    /// Point addition.
    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey;
    /// Returns `true` if the point is the point at infinity.
    fn is_identity(point: &Self::PublicKey) -> bool;
    /// Validates a public key (not infinity, on curve, in the correct subgroup).
    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError>;
    /// Serializes a public key to compressed bytes.
    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8>;
    /// Deserializes a public key from compressed bytes.
    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey>;

    /// Returns the zero scalar.
    fn zero_scalar() -> Self::Scalar;
    /// Returns the identity point (point at infinity).
    fn identity_point() -> Self::PublicKey;
    /// Returns the cofactor as a scalar.
    fn cofactor_scalar() -> Self::Scalar;
}

// =============================================================================
// Curve25519 implementation
// =============================================================================

/// Concrete implementation for Curve25519 (Edwards25519).
#[cfg(feature = "curve25519")]
#[derive(Debug, Clone, Copy)]
pub struct Curve25519;

#[cfg(feature = "curve25519")]
impl Curve for Curve25519 {
    type FieldElement = u64;
    type Scalar = DalekScalar;
    type PublicKey = EdwardsPoint;

    fn curve_id() -> CurveId {
        CurveId::Curve25519
    }
    fn field_bits() -> usize {
        255
    }
    fn cofactor() -> u32 {
        8
    }

    fn order() -> Self::Scalar {
        DalekScalar::from_bytes_mod_order([
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
            0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ])
    }

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        DalekScalar::from_bytes_mod_order(bytes)
    }

    fn scalar_from_be_bytes(bytes: &[u8; 32]) -> CtOption<Self::Scalar> {
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = bytes[31 - i];
        }
        CtOption::new(DalekScalar::from_bytes_mod_order(le), Choice::from(1))
    }

    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8> {
        scalar.as_bytes().to_vec()
    }

    fn associate_value(point: &Self::PublicKey) -> Self::Scalar {
        let comp = point.compress();
        let x = comp.as_bytes();
        let mut low = [0u8; 16];
        low.copy_from_slice(&x[0..16]);
        let low_val = u128::from_le_bytes(low);
        let mut two = [0u8; 32];
        two[16] = 1;
        DalekScalar::from(low_val) + DalekScalar::from_bytes_mod_order(two)
    }

    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey {
        EdwardsPoint::mul_base(scalar)
    }
    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey {
        scalar * point
    }
    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey {
        a + b
    }
    fn is_identity(point: &Self::PublicKey) -> bool {
        point.is_identity()
    }

    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError> {
        if point.is_identity() {
            return Err(AgreementError::InvalidPublicKey);
        }
        if point.compress().decompress().is_none() {
            return Err(AgreementError::InvalidPublicKey);
        }
        let c = DalekScalar::from(Self::cofactor()) * point;
        if c.is_identity() {
            return Err(AgreementError::InvalidPublicKey);
        }
        Ok(())
    }

    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8> {
        point.compress().as_bytes().to_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey> {
        if bytes.len() != 32 {
            return CtOption::new(EdwardsPoint::identity(), Choice::from(0));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        match CompressedEdwardsY(arr).decompress() {
            Some(p) => CtOption::new(p, Choice::from(1)),
            None => CtOption::new(EdwardsPoint::identity(), Choice::from(0)),
        }
    }

    fn zero_scalar() -> Self::Scalar {
        DalekScalar::from(0u64)
    }
    fn identity_point() -> Self::PublicKey {
        EdwardsPoint::identity()
    }
    fn cofactor_scalar() -> Self::Scalar {
        DalekScalar::from(Self::cofactor())
    }
}

// =============================================================================
// Secp256k1 implementation
// =============================================================================

/// Concrete implementation for the secp256k1 (Koblitz) curve.
#[cfg(feature = "secp256k1")]
#[derive(Debug, Clone, Copy)]
pub struct Secp256k1;

#[cfg(feature = "secp256k1")]
impl Curve for Secp256k1 {
    type FieldElement = U256;
    type Scalar = K256Scalar;
    type PublicKey = K256Affine;

    fn curve_id() -> CurveId {
        CurveId::Secp256k1
    }
    fn field_bits() -> usize {
        256
    }
    fn cofactor() -> u32 {
        1
    }

    fn order() -> Self::Scalar {
        const ORDER: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
            0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
            0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
        ];
        K256Scalar::from_repr(K256FieldBytes::from(ORDER)).unwrap()
    }

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            if let Some(s) = K256Scalar::from_repr(K256FieldBytes::from(bytes)).into_option() {
                return s;
            }
        }
    }

    fn scalar_from_be_bytes(bytes: &[u8; 32]) -> CtOption<Self::Scalar> {
        K256Scalar::from_repr(K256FieldBytes::from(*bytes))
    }

    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8> {
        scalar.to_bytes().as_slice().to_vec()
    }

    fn associate_value(point: &Self::PublicKey) -> Self::Scalar {
        let x_bytes = point.to_bytes();
        let x_raw = if x_bytes[0] == 0x04 {
            let mut x = [0u8; 32];
            x.copy_from_slice(&x_bytes[1..33]);
            U256::from_be_slice(&x)
        } else {
            let mut x = [0u8; 32];
            x.copy_from_slice(&x_bytes[1..33]);
            U256::from_be_slice(&x)
        };
        let half = Self::half_len();
        let mod2 = U256::from(1u64) << half;
        let x_mod = x_raw.wrapping_rem(&mod2.into());
        let val = x_mod.wrapping_add(&mod2);
        let val_bytes = val.to_be_bytes();
        K256Scalar::from_repr(K256FieldBytes::from(val_bytes)).unwrap()
    }

    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey {
        (K256Projective::GENERATOR * scalar).to_affine()
    }
    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey {
        (K256Projective::from(*point) * scalar).to_affine()
    }
    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey {
        (K256Projective::from(*a) + K256Projective::from(*b)).to_affine()
    }
    fn is_identity(point: &Self::PublicKey) -> bool {
        use k256::elliptic_curve::group::prime::PrimeCurveAffine;
        bool::from(point.is_identity())
    }

    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError> {
        use k256::elliptic_curve::group::prime::PrimeCurveAffine;
        if bool::from(point.is_identity()) {
            return Err(AgreementError::InvalidPublicKey);
        }
        let encoded = point.to_encoded_point(true);
        let p = K256Affine::from_encoded_point(&encoded);
        if bool::from(p.is_some()) {
            return Ok(());
        }
        Err(AgreementError::InvalidPublicKey)
    }

    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8> {
        point.to_encoded_point(true).as_bytes().to_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey> {
        if let Ok(enc) = k256::EncodedPoint::from_bytes(bytes) {
            return K256Affine::from_encoded_point(&enc);
        }
        CtOption::new(K256Affine::IDENTITY, Choice::from(0))
    }

    fn zero_scalar() -> Self::Scalar {
        K256Scalar::from(0u64)
    }
    fn identity_point() -> Self::PublicKey {
        K256Affine::IDENTITY
    }
    fn cofactor_scalar() -> Self::Scalar {
        K256Scalar::from(Self::cofactor())
    }
}

// =============================================================================
// Secp256r1 (NIST P-256) implementation
// =============================================================================

/// Concrete implementation for the NIST P-256 (secp256r1) curve.
#[cfg(feature = "secp256r1")]
#[derive(Debug, Clone, Copy)]
pub struct Secp256r1;

#[cfg(feature = "secp256r1")]
impl Curve for Secp256r1 {
    type FieldElement = U256;
    type Scalar = P256Scalar;
    type PublicKey = P256Affine;

    fn curve_id() -> CurveId {
        CurveId::Secp256r1
    }
    fn field_bits() -> usize {
        256
    }
    fn cofactor() -> u32 {
        1
    }

    fn order() -> Self::Scalar {
        const ORDER: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
            0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
        ];
        P256Scalar::from_repr(P256FieldBytes::from(ORDER)).unwrap()
    }

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            if let Some(s) = P256Scalar::from_repr(P256FieldBytes::from(bytes)).into_option() {
                return s;
            }
        }
    }

    fn scalar_from_be_bytes(bytes: &[u8; 32]) -> CtOption<Self::Scalar> {
        P256Scalar::from_repr(P256FieldBytes::from(*bytes))
    }

    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8> {
        scalar.to_bytes().as_slice().to_vec()
    }

    fn associate_value(point: &Self::PublicKey) -> Self::Scalar {
        let x_bytes = point.to_bytes();
        let x_raw = if x_bytes[0] == 0x04 {
            let mut x = [0u8; 32];
            x.copy_from_slice(&x_bytes[1..33]);
            U256::from_be_slice(&x)
        } else {
            let mut x = [0u8; 32];
            x.copy_from_slice(&x_bytes[1..33]);
            U256::from_be_slice(&x)
        };
        let half = Self::half_len();
        let mod2 = U256::from(1u64) << half;
        let x_mod = x_raw.wrapping_rem(&mod2.into());
        let val = x_mod.wrapping_add(&mod2);
        let val_bytes = val.to_be_bytes();
        P256Scalar::from_repr(P256FieldBytes::from(val_bytes)).unwrap()
    }

    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey {
        (P256Projective::GENERATOR * scalar).to_affine()
    }
    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey {
        (P256Projective::from(*point) * scalar).to_affine()
    }
    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey {
        (P256Projective::from(*a) + P256Projective::from(*b)).to_affine()
    }
    fn is_identity(point: &Self::PublicKey) -> bool {
        bool::from(point.is_identity())
    }

    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError> {
        if bool::from(point.is_identity()) {
            return Err(AgreementError::InvalidPublicKey);
        }
        let encoded = point.to_encoded_point(true);
        let p = P256Affine::from_encoded_point(&encoded);
        if bool::from(p.is_some()) {
            return Ok(());
        }
        Err(AgreementError::InvalidPublicKey)
    }

    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8> {
        point.to_encoded_point(true).as_bytes().to_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey> {
        if let Ok(enc) = p256::EncodedPoint::from_bytes(bytes) {
            return P256Affine::from_encoded_point(&enc);
        }
        CtOption::new(P256Affine::IDENTITY, Choice::from(0))
    }

    fn zero_scalar() -> Self::Scalar {
        P256Scalar::from(0u64)
    }
    fn identity_point() -> Self::PublicKey {
        P256Affine::IDENTITY
    }
    fn cofactor_scalar() -> Self::Scalar {
        P256Scalar::from(Self::cofactor())
    }
}

// =============================================================================
// Curve448 (Edwards448) implementation
// =============================================================================

/// Concrete implementation for Curve448 (Edwards448).
#[cfg(feature = "curve448")]
#[derive(Debug, Clone, Copy)]
pub struct Curve448;

#[cfg(feature = "curve448")]
impl Curve for Curve448 {
    type FieldElement = u64;
    type Scalar = Dalek448Scalar;
    type PublicKey = Edwards448Point;

    fn curve_id() -> CurveId {
        CurveId::Curve448
    }
    fn field_bits() -> usize {
        448
    }
    fn cofactor() -> u32 {
        4
    }

    fn order() -> Self::Scalar {
        Dalek448Scalar::from(0u64)
    }

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        let mut bytes = [0u8; 56];
        rng.fill_bytes(&mut bytes);
        Dalek448Scalar::from_bytes(&bytes)
    }

    fn scalar_from_be_bytes(_bytes: &[u8; 32]) -> CtOption<Self::Scalar> {
        CtOption::new(Dalek448Scalar::from(0u64), Choice::from(0))
    }

    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8> {
        scalar.to_bytes().to_vec()
    }

    fn associate_value(point: &Self::PublicKey) -> Self::Scalar {
        let comp = point.compress();
        let bytes = comp.to_bytes();
        let mut low = [0u8; 28];
        low.copy_from_slice(&bytes[0..28]);
        let mut arr = [0u8; 56];
        arr[0..28].copy_from_slice(&low);
        arr[28] = 1;
        Dalek448Scalar::from_bytes(&arr)
    }

    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey {
        <Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::generator() * scalar
    }

    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey {
        point * scalar
    }

    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey {
        a + b
    }

    fn is_identity(point: &Self::PublicKey) -> bool {
        point == &<Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::identity()
    }

    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError> {
        if point == &<Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::identity() {
            return Err(AgreementError::InvalidPublicKey);
        }
        let cofactor_scalar = Dalek448Scalar::from(4u64);
        let check = point * cofactor_scalar;
        if check == <Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::identity() {
            return Err(AgreementError::InvalidPublicKey);
        }
        Ok(())
    }

    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8> {
        point.compress().to_bytes().to_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey> {
        if bytes.len() != 57 {
            return CtOption::new(
                <Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::identity(),
                Choice::from(0),
            );
        }
        let mut arr = [0u8; 57];
        arr.copy_from_slice(bytes);
        let ct = CompressedEdwards448(arr).decompress();
        if bool::from(ct.is_some()) {
            CtOption::new(ct.unwrap(), Choice::from(1))
        } else {
            CtOption::new(
                <Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::identity(),
                Choice::from(0),
            )
        }
    }

    fn zero_scalar() -> Self::Scalar {
        Dalek448Scalar::from(0u64)
    }

    fn identity_point() -> Self::PublicKey {
        <Edwards448Point as ed448_goldilocks_plus::elliptic_curve::Group>::identity()
    }

    fn cofactor_scalar() -> Self::Scalar {
        Dalek448Scalar::from(Self::cofactor())
    }
}

// =============================================================================
// Secp384r1 (NIST P-384) implementation
// =============================================================================

/// Concrete implementation for the NIST P-384 (secp384r1) curve.
#[cfg(feature = "p384")]
#[derive(Debug, Clone, Copy)]
pub struct Secp384r1;

#[cfg(feature = "p384")]
impl Curve for Secp384r1 {
    type FieldElement = elliptic_curve::bigint::U384;
    type Scalar = P384Scalar;
    type PublicKey = P384Affine;

    fn curve_id() -> CurveId {
        CurveId::Secp384r1
    }
    fn field_bits() -> usize {
        384
    }
    fn cofactor() -> u32 {
        1
    }

    fn order() -> Self::Scalar {
        let order_bytes = <NistP384 as elliptic_curve::Curve>::ORDER.to_be_bytes();
        let mut fb = P384FieldBytes::default();
        fb.clone_from_slice(&order_bytes);
        P384Scalar::from_repr(fb).unwrap()
    }

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        loop {
            let mut bytes = [0u8; 48];
            rng.fill_bytes(&mut bytes);
            let mut fb = P384FieldBytes::default();
            fb.clone_from_slice(&bytes);
            if let Some(s) = P384Scalar::from_repr(fb).into_option() {
                return s;
            }
        }
    }

    fn scalar_from_be_bytes(_bytes: &[u8; 32]) -> CtOption<Self::Scalar> {
        CtOption::new(P384Scalar::from(0u64), Choice::from(0))
    }

    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8> {
        scalar.to_bytes().as_slice().to_vec()
    }

    fn associate_value(point: &Self::PublicKey) -> Self::Scalar {
        let enc = point.to_encoded_point(true);
        let x_bytes = enc.x().expect("Compressed point must have x coordinate");
        let mut low = [0u8; 24];
        low.copy_from_slice(&x_bytes[48 - 24..]);
        let mut scalar_bytes = [0u8; 48];
        scalar_bytes[48 - 24..].copy_from_slice(&low);
        scalar_bytes[23] |= 1;
        let mut fb = P384FieldBytes::default();
        fb.clone_from_slice(&scalar_bytes);
        P384Scalar::from_repr(fb).unwrap()
    }

    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey {
        (p384::ProjectivePoint::generator() * scalar).to_affine()
    }

    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey {
        (p384::ProjectivePoint::from(*point) * scalar).to_affine()
    }

    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey {
        (p384::ProjectivePoint::from(*a) + p384::ProjectivePoint::from(*b)).to_affine()
    }

    fn is_identity(point: &Self::PublicKey) -> bool {
        bool::from(point.is_identity())
    }

    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError> {
        if bool::from(point.is_identity()) {
            return Err(AgreementError::InvalidPublicKey);
        }
        let encoded = point.to_encoded_point(true);
        let p = P384Affine::from_encoded_point(&encoded);
        if bool::from(p.is_some()) {
            return Ok(());
        }
        Err(AgreementError::InvalidPublicKey)
    }

    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8> {
        point.to_encoded_point(true).as_bytes().to_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey> {
        if let Ok(enc) = p384::EncodedPoint::from_bytes(bytes) {
            return P384Affine::from_encoded_point(&enc);
        }
        CtOption::new(P384Affine::IDENTITY, Choice::from(0))
    }

    fn zero_scalar() -> Self::Scalar {
        P384Scalar::from(0u64)
    }
    fn identity_point() -> Self::PublicKey {
        P384Affine::IDENTITY
    }
    fn cofactor_scalar() -> Self::Scalar {
        P384Scalar::from(Self::cofactor())
    }
}

// =============================================================================
// Secp521r1 (NIST P-521) implementation
// =============================================================================

/// Concrete implementation for the NIST P-521 (secp521r1) curve.
#[cfg(feature = "p521")]
#[derive(Debug, Clone, Copy)]
pub struct Secp521r1;

#[cfg(feature = "p521")]
impl Curve for Secp521r1 {
    type FieldElement = elliptic_curve::bigint::U576;
    type Scalar = P521Scalar;
    type PublicKey = P521Affine;

    fn curve_id() -> CurveId {
        CurveId::Secp521r1
    }
    fn field_bits() -> usize {
        521
    }
    fn cofactor() -> u32 {
        1
    }

    fn order() -> Self::Scalar {
        let order_bytes = <NistP521 as elliptic_curve::Curve>::ORDER.to_be_bytes();
        let mut fb = P521FieldBytes::default();
        fb.clone_from_slice(&order_bytes[72 - 66..]);
        P521Scalar::from_repr(fb).unwrap()
    }

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        loop {
            let mut bytes = [0u8; 66];
            rng.fill_bytes(&mut bytes);
            let mut fb = P521FieldBytes::default();
            fb.clone_from_slice(&bytes);
            if let Some(s) = P521Scalar::from_repr(fb).into_option() {
                return s;
            }
        }
    }

    fn scalar_from_be_bytes(_bytes: &[u8; 32]) -> CtOption<Self::Scalar> {
        CtOption::new(P521Scalar::from(0u64), Choice::from(0))
    }

    fn scalar_to_bytes(scalar: &Self::Scalar) -> Vec<u8> {
        scalar.to_bytes().as_slice().to_vec()
    }

    fn associate_value(point: &Self::PublicKey) -> Self::Scalar {
        let enc = point.to_encoded_point(true);
        let x_bytes = enc.x().expect("Compressed point must have x coordinate");
        let mut low = [0u8; 33];
        low.copy_from_slice(&x_bytes[66 - 33..]);
        low[0] &= 0x1F;
        let mut scalar_bytes = [0u8; 66];
        scalar_bytes[66 - 33..].copy_from_slice(&low);
        scalar_bytes[33] |= 1 << 5;
        let mut fb = P521FieldBytes::default();
        fb.clone_from_slice(&scalar_bytes);
        P521Scalar::from_repr(fb).unwrap()
    }

    fn mul_base(scalar: &Self::Scalar) -> Self::PublicKey {
        (p521::ProjectivePoint::generator() * scalar).to_affine()
    }

    fn mul_scalar(point: &Self::PublicKey, scalar: &Self::Scalar) -> Self::PublicKey {
        (p521::ProjectivePoint::from(*point) * scalar).to_affine()
    }

    fn add_points(a: &Self::PublicKey, b: &Self::PublicKey) -> Self::PublicKey {
        (p521::ProjectivePoint::from(*a) + p521::ProjectivePoint::from(*b)).to_affine()
    }

    fn is_identity(point: &Self::PublicKey) -> bool {
        bool::from(point.is_identity())
    }

    fn validate_public_key(point: &Self::PublicKey) -> Result<(), AgreementError> {
        if bool::from(point.is_identity()) {
            return Err(AgreementError::InvalidPublicKey);
        }
        let encoded = point.to_encoded_point(true);
        let p = P521Affine::from_encoded_point(&encoded);
        if bool::from(p.is_some()) {
            return Ok(());
        }
        Err(AgreementError::InvalidPublicKey)
    }

    fn public_key_to_bytes(point: &Self::PublicKey) -> Vec<u8> {
        point.to_encoded_point(true).as_bytes().to_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> CtOption<Self::PublicKey> {
        if let Ok(enc) = p521::EncodedPoint::from_bytes(bytes) {
            return P521Affine::from_encoded_point(&enc);
        }
        CtOption::new(P521Affine::IDENTITY, Choice::from(0))
    }

    fn zero_scalar() -> Self::Scalar {
        P521Scalar::from(0u64)
    }
    fn identity_point() -> Self::PublicKey {
        P521Affine::IDENTITY
    }
    fn cofactor_scalar() -> Self::Scalar {
        P521Scalar::from(Self::cofactor())
    }
}

// =============================================================================
// CurveId & CurveParameters
// =============================================================================

/// Supported elliptic curve identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CurveId {
    /// Edwards25519 curve (Curve25519).
    Curve25519,
    /// Koblitz curve secp256k1.
    Secp256k1,
    /// NIST P‑256 curve secp256r1.
    Secp256r1,
    /// Edwards448 curve (Curve448).
    Curve448,
    /// NIST P‑384 curve secp384r1.
    Secp384r1,
    /// NIST P‑521 curve secp521r1.
    Secp521r1,
}

/// Curve parameter set, used to select a curve at runtime.
#[derive(Debug, Clone, Copy)]
pub enum CurveParameters {
    /// Curve25519
    Curve25519,
    /// secp256k1
    #[cfg(feature = "secp256k1")]
    Secp256k1,
    /// secp256r1
    #[cfg(feature = "secp256r1")]
    Secp256r1,
    /// Curve448
    #[cfg(feature = "curve448")]
    Curve448,
    /// secp384r1
    #[cfg(feature = "p384")]
    Secp384r1,
    /// secp521r1
    #[cfg(feature = "p521")]
    Secp521r1,
}

impl CurveParameters {
    /// Returns the curve identifier for this parameter set.
    pub fn curve_id(&self) -> CurveId {
        match self {
            Self::Curve25519 => CurveId::Curve25519,
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1 => CurveId::Secp256k1,
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1 => CurveId::Secp256r1,
            #[cfg(feature = "curve448")]
            Self::Curve448 => CurveId::Curve448,
            #[cfg(feature = "p384")]
            Self::Secp384r1 => CurveId::Secp384r1,
            #[cfg(feature = "p521")]
            Self::Secp521r1 => CurveId::Secp521r1,
        }
    }

    /// Returns half the field size in bits for this curve.
    pub fn half_len(&self) -> usize {
        match self {
            #[cfg(feature = "curve25519")]
            Self::Curve25519 => Curve25519::half_len(),
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1 => Secp256k1::half_len(),
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1 => Secp256r1::half_len(),
            #[cfg(feature = "curve448")]
            Self::Curve448 => Curve448::half_len(),
            #[cfg(feature = "p384")]
            Self::Secp384r1 => Secp384r1::half_len(),
            #[cfg(feature = "p521")]
            Self::Secp521r1 => Secp521r1::half_len(),
            #[allow(unreachable_patterns)]
            _ => {
                #[cfg(debug_assertions)]
                panic!("No curve features enabled");
                #[cfg(not(debug_assertions))]
                0
            }
        }
    }

    /// Computes the association value (scalar) from the byte representation of a public key.
    ///
    /// # Errors
    /// Returns `InvalidPublicKey` if the bytes do not decode to a valid point.
    pub fn associate_value_from_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, AgreementError> {
        match self {
            #[cfg(feature = "curve25519")]
            Self::Curve25519 => {
                let p = Curve25519::public_key_from_bytes(bytes);
                if p.is_none().into() {
                    return Err(AgreementError::InvalidPublicKey);
                }
                let s = Curve25519::associate_value(&p.unwrap());
                Ok(Curve25519::scalar_to_bytes(&s))
            }
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1 => {
                let p = Secp256k1::public_key_from_bytes(bytes);
                if p.is_none().into() {
                    return Err(AgreementError::InvalidPublicKey);
                }
                let s = Secp256k1::associate_value(&p.unwrap());
                Ok(Secp256k1::scalar_to_bytes(&s))
            }
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1 => {
                let p = Secp256r1::public_key_from_bytes(bytes);
                if p.is_none().into() {
                    return Err(AgreementError::InvalidPublicKey);
                }
                let s = Secp256r1::associate_value(&p.unwrap());
                Ok(Secp256r1::scalar_to_bytes(&s))
            }
            #[cfg(feature = "curve448")]
            Self::Curve448 => {
                let p = Curve448::public_key_from_bytes(bytes);
                if p.is_none().into() {
                    return Err(AgreementError::InvalidPublicKey);
                }
                let s = Curve448::associate_value(&p.unwrap());
                Ok(Curve448::scalar_to_bytes(&s))
            }
            #[cfg(feature = "p384")]
            Self::Secp384r1 => {
                let p = Secp384r1::public_key_from_bytes(bytes);
                if p.is_none().into() {
                    return Err(AgreementError::InvalidPublicKey);
                }
                let s = Secp384r1::associate_value(&p.unwrap());
                Ok(Secp384r1::scalar_to_bytes(&s))
            }
            #[cfg(feature = "p521")]
            Self::Secp521r1 => {
                let p = Secp521r1::public_key_from_bytes(bytes);
                if p.is_none().into() {
                    return Err(AgreementError::InvalidPublicKey);
                }
                let s = Secp521r1::associate_value(&p.unwrap());
                Ok(Secp521r1::scalar_to_bytes(&s))
            }
            #[allow(unreachable_patterns)]
            _ => Err(AgreementError::UnsupportedCurve),
        }
    }
}