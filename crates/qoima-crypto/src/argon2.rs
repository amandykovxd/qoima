//! Argon2id, RFC 9106 (version 0x13).
//!
//! Section references: 3.1 (parameters), 3.2 (the main procedure, H0 and
//! the block filling), 3.3 (the variable-length hash H'), 3.4 (indexing:
//! 3.4.1.1 data-dependent, 3.4.1.2 data-independent, 3.4.1.3 Argon2id
//! hybrid; 3.4.2 mapping J1/J2 to a reference block), 3.5 (compression
//! function G), 3.6 (permutation P and GB).
//!
//! Lanes are computed one after another on a single thread, which gives the
//! same output as a parallel implementation (RFC 9106 section 3.2 only
//! requires the synchronisation points between slices to be respected).
//!
//! # Constant time
//! Argon2id is a hybrid by design. The first half of the first pass uses
//! data-independent addressing, so its memory access pattern does not depend
//! on the password. Afterwards block addresses are derived from block
//! contents, so the access pattern depends on the password (RFC 9106 section
//! 3.4.1.3, section 7.2). An attacker who can observe the cache or memory bus
//! during the computation learns something about the password. On the
//! device, the PIN is combined with a secret held in OTP, so such an
//! observation alone does not allow an offline search; `docs/threat-model.md`
//! discusses this.

use crate::blake2b::Blake2b;
use crate::zeroize::Zeroize;

/// One 1 KiB memory block (128 words).
pub type Block = [u64; 128];

/// Argon2 version 1.3.
const VERSION: u32 = 0x13;
/// Argon2 type identifier for Argon2id (RFC 9106 section 3.2).
const TYPE_ID: u32 = 2;
/// Number of slices per pass (sync points), RFC 9106 section 3.4.
const SYNC_POINTS: u32 = 4;

/// Argon2id cost parameters (RFC 9106 section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Memory size m in KiB.
    pub m_cost: u32,
    /// Number of passes t.
    pub t_cost: u32,
    /// Degree of parallelism p (lanes).
    pub lanes: u32,
}

/// Parameter errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Error {
    /// p must be 1..=2^24-1.
    BadLanes,
    /// t must be at least 1.
    BadPasses,
    /// m must be at least 8p KiB.
    MemoryTooSmall,
    /// The tag must be 4..=2^32-1 bytes.
    BadTagLength,
    /// The salt must be at least 8 bytes.
    SaltTooShort,
    /// Password, salt, secret or associated data longer than 2^32-1 bytes.
    InputTooLong,
    /// The caller's memory buffer is smaller than `Params::blocks()`.
    BufferTooSmall,
}

impl Params {
    /// Number of 1 KiB blocks used: m' = 4 * p * floor(m / 4p).
    pub fn blocks(&self) -> usize {
        let p4 = 4 * self.lanes;
        ((self.m_cost / p4) * p4) as usize
    }

    fn validate(&self) -> Result<(), Argon2Error> {
        if self.lanes == 0 || self.lanes > 0x00ff_ffff {
            return Err(Argon2Error::BadLanes);
        }
        if self.t_cost == 0 {
            return Err(Argon2Error::BadPasses);
        }
        if (self.m_cost as u64) < 8 * self.lanes as u64 {
            return Err(Argon2Error::MemoryTooSmall);
        }
        Ok(())
    }
}

fn len32(x: &[u8]) -> Result<[u8; 4], Argon2Error> {
    u32::try_from(x.len()).map(|n| n.to_le_bytes()).map_err(|_| Argon2Error::InputTooLong)
}

/// H', the variable-length hash of RFC 9106 section 3.3, over the
/// concatenation of `parts`.
fn h_prime(out: &mut [u8], parts: &[&[u8]]) {
    let t = out.len() as u32;
    if out.len() <= 64 {
        let mut h = Blake2b::new(out.len()).expect("1..=64");
        h.update(&t.to_le_bytes());
        for p in parts {
            h.update(p);
        }
        h.finalize_into(out);
        return;
    }
    // r = ceil(T/32) - 2; V1..Vr are 64 bytes, each contributing 32 bytes;
    // V_{r+1} has T - 32r bytes.
    let r = out.len().div_ceil(32) - 2;
    let mut v = [0u8; 64];
    let mut h = Blake2b::new(64).expect("64");
    h.update(&t.to_le_bytes());
    for p in parts {
        h.update(p);
    }
    h.finalize_into(&mut v);
    out[..32].copy_from_slice(&v[..32]);
    for i in 1..r {
        let mut h = Blake2b::new(64).expect("64");
        h.update(&v);
        h.finalize_into(&mut v);
        out[32 * i..32 * i + 32].copy_from_slice(&v[..32]);
    }
    let last = out.len() - 32 * r;
    let mut h = Blake2b::new(last).expect("1..=64");
    h.update(&v);
    h.finalize_into(&mut out[32 * r..]);
    v.zeroize();
}

/// GB, RFC 9106 section 3.6: BLAKE2b's G with the additions replaced by
/// a + b + 2 * lo32(a) * lo32(b).
#[inline(always)]
fn fblamka(x: u64, y: u64) -> u64 {
    let m = (x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff);
    x.wrapping_add(y).wrapping_add(m.wrapping_mul(2))
}

#[inline(always)]
fn gb(v: &mut Block, a: usize, b: usize, c: usize, d: usize) {
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Permutation P on sixteen words given by their indices in the block.
#[inline(always)]
fn permute(v: &mut Block, i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// Compression function G(X, Y), RFC 9106 section 3.5. Returns
/// `G(x, y)`, or `G(x, y) XOR old` when `old` is given (passes after the
/// first, version 0x13).
fn compress(x: &Block, y: &Block, old: Option<&Block>) -> Block {
    let mut r = [0u64; 128];
    for k in 0..128 {
        r[k] = x[k] ^ y[k];
    }
    let mut q = r;
    // P applied to each row of eight 16-byte registers: words 16i..16i+15.
    for i in 0..8 {
        let b = 16 * i;
        permute(
            &mut q,
            [
                b,
                b + 1,
                b + 2,
                b + 3,
                b + 4,
                b + 5,
                b + 6,
                b + 7,
                b + 8,
                b + 9,
                b + 10,
                b + 11,
                b + 12,
                b + 13,
                b + 14,
                b + 15,
            ],
        );
    }
    // Then to each column: words 2i, 2i+1, 2i+16, 2i+17, ..., 2i+112, 2i+113.
    for i in 0..8 {
        let b = 2 * i;
        permute(
            &mut q,
            [
                b,
                b + 1,
                b + 16,
                b + 17,
                b + 32,
                b + 33,
                b + 48,
                b + 49,
                b + 64,
                b + 65,
                b + 80,
                b + 81,
                b + 96,
                b + 97,
                b + 112,
                b + 113,
            ],
        );
    }
    let mut z = [0u64; 128];
    for k in 0..128 {
        z[k] = q[k] ^ r[k];
        if let Some(o) = old {
            z[k] ^= o[k];
        }
    }
    r.zeroize();
    q.zeroize();
    z
}

fn block_from_bytes(b: &[u8; 1024]) -> Block {
    let mut out = [0u64; 128];
    for (w, c) in out.iter_mut().zip(b.as_chunks::<8>().0.iter()) {
        let mut a = [0u8; 8];
        a.copy_from_slice(c);
        *w = u64::from_le_bytes(a);
    }
    out
}

/// Computes Argon2id into `tag` using `memory` as the work area.
///
/// `memory` must hold at least `params.blocks()` blocks; it is erased before
/// returning. `secret` is the optional key K and `ad` the optional
/// associated data X of RFC 9106 section 3.1.
pub fn argon2id(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    memory: &mut [Block],
    tag: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    if tag.len() < 4 || u32::try_from(tag.len()).is_err() {
        return Err(Argon2Error::BadTagLength);
    }
    if salt.len() < 8 {
        return Err(Argon2Error::SaltTooShort);
    }
    let m_blocks = params.blocks();
    if memory.len() < m_blocks {
        return Err(Argon2Error::BufferTooSmall);
    }
    let memory = &mut memory[..m_blocks];
    let lanes = params.lanes as usize;
    let lane_len = m_blocks / lanes;
    let segment_len = lane_len / SYNC_POINTS as usize;

    // H0, RFC 9106 section 3.2 step 1.
    let mut h0 = [0u8; 64];
    {
        let mut h = Blake2b::new(64).expect("64");
        h.update(&params.lanes.to_le_bytes());
        h.update(&(tag.len() as u32).to_le_bytes());
        h.update(&params.m_cost.to_le_bytes());
        h.update(&params.t_cost.to_le_bytes());
        h.update(&VERSION.to_le_bytes());
        h.update(&TYPE_ID.to_le_bytes());
        h.update(&len32(password)?);
        h.update(password);
        h.update(&len32(salt)?);
        h.update(salt);
        h.update(&len32(secret)?);
        h.update(secret);
        h.update(&len32(ad)?);
        h.update(ad);
        h.finalize_into(&mut h0);
    }

    // Steps 3 and 4: the first two blocks of every lane.
    let mut buf = [0u8; 1024];
    for l in 0..lanes {
        for j in 0..2u32 {
            h_prime(&mut buf, &[&h0, &j.to_le_bytes(), &(l as u32).to_le_bytes()]);
            memory[l * lane_len + j as usize] = block_from_bytes(&buf);
        }
    }
    buf.zeroize();
    h0.zeroize();

    let zero: Block = [0u64; 128];
    for pass in 0..params.t_cost {
        for slice in 0..SYNC_POINTS {
            for l in 0..lanes {
                // RFC 9106 section 3.4.1.3: data-independent addressing for
                // the first two slices of the first pass.
                let data_independent = pass == 0 && slice < SYNC_POINTS / 2;
                let mut input: Block = [0u64; 128];
                let mut addresses: Block = [0u64; 128];
                if data_independent {
                    // Section 3.4.1.2: Z = (r, l, sl, m', t, y, i, 0...).
                    input[0] = pass as u64;
                    input[1] = l as u64;
                    input[2] = slice as u64;
                    input[3] = m_blocks as u64;
                    input[4] = params.t_cost as u64;
                    input[5] = TYPE_ID as u64;
                }
                let start = if pass == 0 && slice == 0 { 2 } else { 0 };
                if data_independent && start == 2 {
                    // The address block for this segment is normally made
                    // when index % 128 == 0, which index 0 and 1 skip.
                    input[6] += 1;
                    addresses = compress(&zero, &compress(&zero, &input, None), None);
                }
                for index in start..segment_len {
                    let col = slice as usize * segment_len + index;
                    let cur = l * lane_len + col;
                    let prev = if col == 0 { l * lane_len + lane_len - 1 } else { cur - 1 };

                    let pseudo_rand = if data_independent {
                        if index % 128 == 0 {
                            input[6] += 1;
                            addresses = compress(&zero, &compress(&zero, &input, None), None);
                        }
                        addresses[index % 128]
                    } else {
                        memory[prev][0]
                    };
                    let j1 = pseudo_rand & 0xffff_ffff;
                    let j2 = pseudo_rand >> 32;

                    // Section 3.4.2: the reference lane.
                    let ref_lane = if pass == 0 && slice == 0 { l } else { (j2 % lanes as u64) as usize };
                    let same_lane = ref_lane == l;

                    // Size of the reference set W.
                    let area: u64 = if pass == 0 {
                        if slice == 0 {
                            index as u64 - 1
                        } else if same_lane {
                            (slice as usize * segment_len + index) as u64 - 1
                        } else {
                            (slice as usize * segment_len) as u64 - u64::from(index == 0)
                        }
                    } else if same_lane {
                        (lane_len - segment_len + index) as u64 - 1
                    } else {
                        (lane_len - segment_len) as u64 - u64::from(index == 0)
                    };

                    // x = J1^2 / 2^32; y = |W| * x / 2^32; zz = |W| - 1 - y.
                    let x = (j1 * j1) >> 32;
                    let y = (area * x) >> 32;
                    let rel = area - 1 - y;
                    let start_pos: u64 = if pass == 0 || slice == SYNC_POINTS - 1 {
                        0
                    } else {
                        (slice as usize + 1) as u64 * segment_len as u64
                    };
                    let ref_col = ((start_pos + rel) % lane_len as u64) as usize;
                    let ref_idx = ref_lane * lane_len + ref_col;

                    let new = if pass == 0 {
                        compress(&memory[prev], &memory[ref_idx], None)
                    } else {
                        compress(&memory[prev], &memory[ref_idx], Some(&memory[cur]))
                    };
                    memory[cur] = new;
                }
                input.zeroize();
                addresses.zeroize();
            }
        }
    }

    // Final block C = XOR of the last block of each lane, then H'(T, C).
    let mut c = memory[lane_len - 1];
    for l in 1..lanes {
        let last = &memory[l * lane_len + lane_len - 1];
        for k in 0..128 {
            c[k] ^= last[k];
        }
    }
    let mut cbytes = [0u8; 1024];
    for (ch, w) in cbytes.as_chunks_mut::<8>().0.iter_mut().zip(c.iter()) {
        ch.copy_from_slice(&w.to_le_bytes());
    }
    h_prime(tag, &[&cbytes]);
    cbytes.zeroize();
    c.zeroize();
    memory.zeroize();
    Ok(())
}

/// Like [`argon2id`], allocating the work area on the heap.
#[cfg(feature = "alloc")]
pub fn argon2id_alloc(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    tag: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    let mut mem = alloc::vec![[0u64; 128]; params.blocks()];
    argon2id(params, password, salt, secret, ad, &mut mem, tag)
}
