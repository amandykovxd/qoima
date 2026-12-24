//! Points on secp256k1, y^2 = x^3 + 7 over F_p (SEC 2 v2.0 section 2.4.1).
//!
//! Points are kept in homogeneous projective coordinates (X : Y : Z), with
//! the identity as (0 : 1 : 0). Addition and doubling use the complete
//! formulas of Renes, Costello and Batina, "Complete addition formulas for
//! prime order elliptic curves" (EUROCRYPT 2016, ePrint 2015/1060),
//! Algorithm 7 (addition, a = 0) and Algorithm 9 (doubling, a = 0). Complete
//! means the same formula is correct for every input pair, including P + P,
//! P + (-P) and the identity, so no input-dependent special case exists.
//!
//! # Constant time
//! [`Point::add`], [`Point::double`] and [`Point::mul`] run the same
//! sequence of field operations for every input. Table lookups in `mul`
//! scan the whole table and select with masks.

use super::field::Fe;
use super::scalar::Scalar;
use crate::ct::{Choice, eq_u64};
use crate::zeroize::Zeroize;

/// 3b for b = 7.
const B3: u64 = 21;

/// The generator G (SEC 2 v2.0 section 2.4.1, uncompressed form).
pub(crate) const GX: [u8; 32] = [
    0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07, 0x02, 0x9B, 0xFC,
    0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98,
];
pub(crate) const GY: [u8; 32] = [
    0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65, 0x5D, 0xA4, 0xFB, 0xFC, 0x0E, 0x11, 0x08, 0xA8, 0xFD, 0x17, 0xB4,
    0x48, 0xA6, 0x85, 0x54, 0x19, 0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8,
];

/// A point in projective coordinates.
#[derive(Clone, Copy)]
pub struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// A point in affine coordinates, never the identity.
#[derive(Clone, Copy)]
pub struct Affine {
    /// x coordinate.
    pub x: Fe,
    /// y coordinate.
    pub y: Fe,
}

impl Affine {
    /// Checks y^2 = x^3 + 7.
    pub fn is_on_curve(&self) -> Choice {
        let lhs = self.y.square();
        let rhs = self.x.square().mul(&self.x).add(&Fe::from_u64(7));
        lhs.ct_eq(&rhs)
    }

    /// The point with x coordinate `x` and the requested parity of y, if
    /// x^3 + 7 is a square (SEC 1 v2.0 section 2.3.4 step 2.4).
    pub fn decompress(x: &Fe, y_odd: Choice) -> Option<Affine> {
        let rhs = x.square().mul(x).add(&Fe::from_u64(7));
        let (y, ok) = rhs.sqrt();
        if !ok.declassify() {
            return None;
        }
        let parity_ok = eq_u64(y.is_odd().unwrap_u8() as u64, y_odd.unwrap_u8() as u64);
        let y = Fe::select(&y.neg(), &y, parity_ok);
        Some(Affine { x: *x, y })
    }
}

impl Point {
    /// The identity (point at infinity).
    pub const IDENTITY: Point = Point { x: Fe::ZERO, y: Fe::ONE, z: Fe::ZERO };

    /// The generator.
    pub fn generator() -> Point {
        Point::from_affine(&Affine {
            x: Fe::from_bytes(&GX).expect("G.x < p"),
            y: Fe::from_bytes(&GY).expect("G.y < p"),
        })
    }

    /// Lifts an affine point.
    pub fn from_affine(a: &Affine) -> Point {
        Point { x: a.x, y: a.y, z: Fe::ONE }
    }

    /// 1 if this is the identity.
    pub fn is_identity(&self) -> Choice {
        self.z.is_zero()
    }

    /// Converts to affine; `None` for the identity.
    ///
    /// # Constant time
    /// The inversion is constant time; only the public identity check
    /// branches.
    pub fn to_affine(&self) -> Option<Affine> {
        if self.is_identity().declassify() {
            return None;
        }
        let zinv = self.z.invert();
        Some(Affine { x: self.x.mul(&zinv), y: self.y.mul(&zinv) })
    }

    /// -P.
    pub fn neg(&self) -> Point {
        Point { x: self.x, y: self.y.neg(), z: self.z }
    }

    /// Projective equality: X1 Z2 = X2 Z1 and Y1 Z2 = Y2 Z1.
    pub fn ct_eq(&self, o: &Point) -> Choice {
        let a = self.x.mul(&o.z).ct_eq(&o.x.mul(&self.z));
        let b = self.y.mul(&o.z).ct_eq(&o.y.mul(&self.z));
        a & b
    }

    /// `b` if `c` is true, else `a`.
    pub fn select(a: &Point, b: &Point, c: Choice) -> Point {
        Point { x: Fe::select(&a.x, &b.x, c), y: Fe::select(&a.y, &b.y, c), z: Fe::select(&a.z, &b.z, c) }
    }

    /// P + Q, RCB 2016 Algorithm 7 (a = 0), written as its closed form:
    ///
    /// X3 = (X1Y2 + X2Y1)(Y1Y2 - 3bZ1Z2) - 3b(Y1Z2 + Y2Z1)(X1Z2 + X2Z1)
    /// Y3 = (Y1Y2 + 3bZ1Z2)(Y1Y2 - 3bZ1Z2) + 9bX1X2(X1Z2 + X2Z1)
    /// Z3 = (Y1Z2 + Y2Z1)(Y1Y2 + 3bZ1Z2) + 3X1X2(X1Y2 + X2Y1)
    pub fn add(&self, o: &Point) -> Point {
        let xx = self.x.mul(&o.x);
        let yy = self.y.mul(&o.y);
        let zz = self.z.mul(&o.z);
        let xy_pairs = self.x.add(&self.y).mul(&o.x.add(&o.y)).sub(&xx.add(&yy));
        let yz_pairs = self.y.add(&self.z).mul(&o.y.add(&o.z)).sub(&yy.add(&zz));
        let xz_pairs = self.x.add(&self.z).mul(&o.x.add(&o.z)).sub(&xx.add(&zz));
        let bzz3 = zz.mul_small(B3);
        let yy_m_bzz3 = yy.sub(&bzz3);
        let yy_p_bzz3 = yy.add(&bzz3);
        let byz3 = yz_pairs.mul_small(B3);
        let xx3 = xx.mul_small(3);
        let bxx9 = xx3.mul_small(B3);
        Point {
            x: xy_pairs.mul(&yy_m_bzz3).sub(&byz3.mul(&xz_pairs)),
            y: yy_p_bzz3.mul(&yy_m_bzz3).add(&bxx9.mul(&xz_pairs)),
            z: yz_pairs.mul(&yy_p_bzz3).add(&xx3.mul(&xy_pairs)),
        }
    }

    /// 2P, RCB 2016 Algorithm 9 (a = 0):
    ///
    /// X3 = 2XY(Y^2 - 9bZ^2)
    /// Y3 = (Y^2 - 9bZ^2)(Y^2 + 3bZ^2) + 24bY^2Z^2
    /// Z3 = 8Y^3Z
    pub fn double(&self) -> Point {
        let yy = self.y.square();
        let zz = self.z.square();
        let xy2 = self.x.mul(&self.y).double();
        let bzz3 = zz.mul_small(B3);
        let bzz9 = bzz3.mul_small(3);
        let yy_m_bzz9 = yy.sub(&bzz9);
        let yy_p_bzz3 = yy.add(&bzz3);
        let yy_zz = yy.mul(&zz);
        let t = yy_zz.mul_small(24 * 7);
        Point {
            x: xy2.mul(&yy_m_bzz9),
            y: yy_m_bzz9.mul(&yy_p_bzz3).add(&t),
            z: yy.mul(&self.y).mul(&self.z).mul_small(8),
        }
    }

    /// k * P with a fixed 4-bit window.
    ///
    /// # Constant time
    /// 64 iterations of four doublings and one addition, for every scalar.
    /// The table entry is chosen by scanning all 16 entries and selecting
    /// with a mask, so neither branches nor memory addresses depend on k.
    /// Adding the identity (window value 0) goes through the same complete
    /// formula as any other addition.
    pub fn mul(&self, k: &Scalar) -> Point {
        let mut table = [Point::IDENTITY; 16];
        table[1] = *self;
        for i in 2..16 {
            table[i] = if i % 2 == 0 { table[i / 2].double() } else { table[i - 1].add(self) };
        }
        let mut bytes = k.to_bytes();
        let mut acc = Point::IDENTITY;
        for &byte in bytes.iter() {
            for nibble in [byte >> 4, byte & 0x0f] {
                acc = acc.double().double().double().double();
                let mut t = Point::IDENTITY;
                for (j, entry) in table.iter().enumerate() {
                    let hit = eq_u64(j as u64, nibble as u64);
                    t = Point::select(&t, entry, hit);
                }
                acc = acc.add(&t);
            }
        }
        bytes.zeroize();
        for e in table.iter_mut() {
            e.zeroize();
        }
        acc
    }

    /// k * P for public k and P, by plain double-and-add. Used only in
    /// signature verification, where every input is public.
    pub fn mul_vartime(&self, k: &Scalar) -> Point {
        let mut acc = Point::IDENTITY;
        for i in (0..256).rev() {
            acc = acc.double();
            if k.bit_vartime(i) {
                acc = acc.add(self);
            }
        }
        acc
    }
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.0.zeroize();
        self.y.0.zeroize();
        self.z.0.zeroize();
    }
}
