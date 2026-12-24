//! The fountain code behind animated QR codes (BCR-2024-001, "MUR").
//!
//! A message is cut into `seq_len` equal fragments. Parts 1 to `seq_len`
//! carry one fragment each, in order. Later parts carry the XOR of a
//! pseudorandom set of fragments, chosen by [`Xoshiro256`] seeded with
//! the part's sequence number and the message checksum, so a receiver
//! that missed some frames of the animation can still finish from the
//! ones that follow.
//!
//! The decoder takes parts from an untrusted sender. It bounds the
//! message size, the number of fragments and the number of mixed parts it
//! keeps, and it checks every part against the first one it accepted.

use crate::cbor::{CborError, Reader, Writer};
use crate::crc32::crc32;
use crate::xoshiro::Xoshiro256;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Largest message the decoder reassembles: 1 MiB.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;
/// Most fragments a message may be cut into.
pub const MAX_SEQ_LEN: usize = 4096;
/// Default lower bound on the fragment length, as in the reference.
pub const DEFAULT_MIN_FRAGMENT_LEN: usize = 10;

/// Why a part or a message was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FountainError {
    /// The part's CBOR is malformed.
    Cbor(CborError),
    /// Sequence number 0, an empty message or fragment, or a fragment
    /// count that does not fit the message length.
    InvalidPart,
    /// Message longer than [`MAX_MESSAGE_LEN`] or more fragments than
    /// [`MAX_SEQ_LEN`].
    TooLarge,
    /// The part belongs to a different message than the first part.
    Inconsistent,
    /// All fragments arrived but the message checksum does not match.
    InvalidChecksum,
}

impl From<CborError> for FountainError {
    fn from(e: CborError) -> Self {
        FountainError::Cbor(e)
    }
}

impl fmt::Display for FountainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FountainError::Cbor(e) => write!(f, "part: {e}"),
            FountainError::InvalidPart => f.write_str("malformed fountain part"),
            FountainError::TooLarge => f.write_str("message too large"),
            FountainError::Inconsistent => f.write_str("part belongs to a different message"),
            FountainError::InvalidChecksum => f.write_str("message checksum does not match"),
        }
    }
}

/// One part as sent: `[seqNum, seqLen, messageLen, checksum, data]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// Sequence number, starting at 1.
    pub seq_num: u32,
    /// Number of fragments in the message.
    pub seq_len: u32,
    /// Message length without padding.
    pub message_len: u32,
    /// CRC-32 of the message.
    pub checksum: u32,
    /// One fragment or the XOR of several.
    pub data: Vec<u8>,
}

impl Part {
    /// The CBOR encoding of the part.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.array(5)
            .uint(self.seq_num.into())
            .uint(self.seq_len.into())
            .uint(self.message_len.into())
            .uint(self.checksum.into())
            .bytes(&self.data);
        w.into_vec()
    }

    /// Parses a part and checks that its fields are consistent with each
    /// other and within the decoder's limits.
    pub fn from_cbor(data: &[u8]) -> Result<Part, FountainError> {
        let mut r = Reader::new(data);
        if r.array()? != 5 {
            return Err(FountainError::Cbor(CborError::UnexpectedType));
        }
        let seq_num = r.u32()?;
        let seq_len = r.u32()?;
        let message_len = r.u32()?;
        let checksum = r.u32()?;
        let fragment = r.bytes()?;
        r.finish()?;
        let part = Part { seq_num, seq_len, message_len, checksum, data: fragment.to_vec() };
        part.check()?;
        Ok(part)
    }

    fn check(&self) -> Result<(), FountainError> {
        let (n, m, f) = (self.seq_len as usize, self.message_len as usize, self.data.len());
        if self.seq_num == 0 || n == 0 || m == 0 || f == 0 {
            return Err(FountainError::InvalidPart);
        }
        if m > MAX_MESSAGE_LEN || n > MAX_SEQ_LEN {
            return Err(FountainError::TooLarge);
        }
        // The encoder cuts the message into ceil(m / f) fragments of f
        // bytes, so exactly that many must cover it.
        if m.div_ceil(f) != n {
            return Err(FountainError::InvalidPart);
        }
        Ok(())
    }
}

/// Fragment length the encoder uses: the length that gives the fewest
/// fragments not longer than `max_len`, but no fragment shorter than
/// `min_len` (unless the whole message is shorter).
pub fn nominal_fragment_len(message_len: usize, min_len: usize, max_len: usize) -> usize {
    assert!(message_len > 0 && min_len > 0 && max_len >= min_len);
    let max_count = (message_len / min_len).max(1);
    let mut len = message_len;
    for count in 1..=max_count {
        len = message_len.div_ceil(count);
        if len <= max_len {
            break;
        }
    }
    len
}

/// Cuts `message` into fragments of `fragment_len` bytes, padding the last
/// one with zeros.
pub fn partition(message: &[u8], fragment_len: usize) -> Vec<Vec<u8>> {
    message
        .chunks(fragment_len)
        .map(|c| {
            let mut f = c.to_vec();
            f.resize(fragment_len, 0);
            f
        })
        .collect()
}

/// Walker's alias method, built exactly as the reference builds it so
/// that sender and receiver draw the same values.
#[derive(Clone, Debug)]
pub struct Sampler {
    probs: Vec<f64>,
    aliases: Vec<usize>,
}

impl Sampler {
    /// A sampler for weights `weights` (all positive).
    pub fn new(weights: &[f64]) -> Sampler {
        let n = weights.len();
        assert!(n > 0);
        let sum: f64 = weights.iter().sum();
        let mut p: Vec<f64> = weights.iter().map(|w| w * n as f64 / sum).collect();
        let mut small = Vec::new();
        let mut large = Vec::new();
        for i in (0..n).rev() {
            if p[i] < 1.0 { small.push(i) } else { large.push(i) }
        }
        let mut probs = vec![0.0; n];
        let mut aliases = vec![0; n];
        while !small.is_empty() && !large.is_empty() {
            let a = small.pop().expect("not empty");
            let g = large.pop().expect("not empty");
            probs[a] = p[a];
            aliases[a] = g;
            p[g] += p[a] - 1.0;
            if p[g] < 1.0 { small.push(g) } else { large.push(g) }
        }
        for i in large.into_iter().chain(small) {
            probs[i] = 1.0;
        }
        Sampler { probs, aliases }
    }

    /// Draws an index, using two doubles from `rng`.
    pub fn next(&self, rng: &mut Xoshiro256) -> usize {
        let r1 = rng.next_double();
        let r2 = rng.next_double();
        let i = (self.probs.len() as f64 * r1) as usize;
        if r2 < self.probs[i] { i } else { self.aliases[i] }
    }
}

/// Picks `count` distinct items of `items` in a pseudorandom order.
pub fn shuffled<T: Copy>(items: &[T], rng: &mut Xoshiro256, count: usize) -> Vec<T> {
    let mut remaining = items.to_vec();
    let mut out = Vec::with_capacity(count);
    while out.len() < count && !remaining.is_empty() {
        let i = rng.next_int(0, remaining.len() as u64 - 1) as usize;
        out.push(remaining.remove(i));
    }
    out
}

/// Decides which fragments each part mixes.
#[derive(Clone, Debug)]
pub struct FragmentChooser {
    seq_len: usize,
    checksum: u32,
    degrees: Sampler,
}

impl FragmentChooser {
    /// A chooser for a message of `seq_len` fragments with checksum
    /// `checksum`.
    pub fn new(seq_len: usize, checksum: u32) -> FragmentChooser {
        let weights: Vec<f64> = (1..=seq_len).map(|i| 1.0 / i as f64).collect();
        FragmentChooser { seq_len, checksum, degrees: Sampler::new(&weights) }
    }

    /// Draws how many fragments a part mixes: weight `1/d` for degree `d`.
    pub fn degree(&self, rng: &mut Xoshiro256) -> usize {
        self.degrees.next(rng) + 1
    }

    /// The fragment indexes of part `seq_num` (at least 1), sorted.
    pub fn choose(&self, seq_num: u32) -> Vec<usize> {
        let n = seq_num as usize;
        if n <= self.seq_len {
            return vec![n - 1];
        }
        let mut seed = [0u8; 8];
        seed[..4].copy_from_slice(&seq_num.to_be_bytes());
        seed[4..].copy_from_slice(&self.checksum.to_be_bytes());
        let mut rng = Xoshiro256::from_seed(&seed);
        let degree = self.degree(&mut rng);
        let all: Vec<usize> = (0..self.seq_len).collect();
        let mut chosen = shuffled(&all, &mut rng, degree);
        chosen.sort_unstable();
        chosen
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// Produces the parts of one message, in sequence.
#[derive(Clone, Debug)]
pub struct Encoder {
    message_len: u32,
    checksum: u32,
    fragments: Vec<Vec<u8>>,
    chooser: FragmentChooser,
    seq_num: u32,
}

impl Encoder {
    /// An encoder that cuts `message` into fragments of at most
    /// `max_fragment_len` bytes.
    ///
    /// # Panics
    /// If the message is empty or longer than [`MAX_MESSAGE_LEN`], or if
    /// `max_fragment_len` is below `min_fragment_len`.
    pub fn new(message: &[u8], max_fragment_len: usize, min_fragment_len: usize) -> Encoder {
        assert!(!message.is_empty() && message.len() <= MAX_MESSAGE_LEN);
        let fragment_len = nominal_fragment_len(message.len(), min_fragment_len, max_fragment_len);
        let fragments = partition(message, fragment_len);
        assert!(fragments.len() <= MAX_SEQ_LEN, "too many fragments");
        let checksum = crc32(message);
        Encoder {
            message_len: message.len() as u32,
            checksum,
            chooser: FragmentChooser::new(fragments.len(), checksum),
            fragments,
            seq_num: 0,
        }
    }

    /// Number of fragments.
    pub fn seq_len(&self) -> usize {
        self.fragments.len()
    }

    /// Whether every fragment has gone out at least once in its own part.
    pub fn is_complete(&self) -> bool {
        self.seq_num as usize >= self.seq_len()
    }

    /// The next part. After part `seq_len` the parts are mixed, so the
    /// sequence can go on for as long as a receiver needs.
    pub fn next_part(&mut self) -> Part {
        // Sequence number 0 is not valid; skip it if the count ever wraps.
        self.seq_num = self.seq_num.wrapping_add(1).max(1);
        let indexes = self.chooser.choose(self.seq_num);
        let mut data = vec![0u8; self.fragments[0].len()];
        for i in indexes {
            xor_into(&mut data, &self.fragments[i]);
        }
        Part {
            seq_num: self.seq_num,
            seq_len: self.seq_len() as u32,
            message_len: self.message_len,
            checksum: self.checksum,
            data,
        }
    }
}

/// Whether sorted `a` is a strict subset of sorted `b`.
fn strict_subset(a: &[usize], b: &[usize]) -> bool {
    if a.len() >= b.len() {
        return false;
    }
    let mut j = 0;
    for x in a {
        while j < b.len() && b[j] < *x {
            j += 1;
        }
        if j == b.len() || b[j] != *x {
            return false;
        }
        j += 1;
    }
    true
}

/// Sorted `b` without the items of sorted `a`.
fn difference(b: &[usize], a: &[usize]) -> Vec<usize> {
    b.iter().filter(|x| a.binary_search(x).is_err()).copied().collect()
}

#[derive(Clone, Debug)]
struct Pending {
    indexes: Vec<usize>,
    data: Vec<u8>,
}

/// Reduces `p` by `q` if `q`'s fragments are a strict subset of `p`'s.
fn reduce(p: &mut Pending, q_indexes: &[usize], q_data: &[u8]) {
    if strict_subset(q_indexes, &p.indexes) {
        p.indexes = difference(&p.indexes, q_indexes);
        xor_into(&mut p.data, q_data);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Expected {
    seq_len: u32,
    message_len: u32,
    checksum: u32,
    fragment_len: usize,
}

/// Reassembles a message from parts received in any order.
#[derive(Clone, Debug, Default)]
pub struct Decoder {
    expected: Option<Expected>,
    chooser: Option<FragmentChooser>,
    simple: BTreeMap<usize, Vec<u8>>,
    mixed: BTreeMap<Vec<usize>, Vec<u8>>,
    queue: VecDeque<Pending>,
    result: Option<Result<Vec<u8>, FountainError>>,
    processed: usize,
}

impl Decoder {
    /// A decoder that has seen nothing yet.
    pub fn new() -> Decoder {
        Decoder::default()
    }

    /// Accepts one part. Returns `Ok(false)` if the decoder is already
    /// finished, and an error if the part does not belong to the message
    /// the first part started.
    pub fn receive(&mut self, part: &Part) -> Result<bool, FountainError> {
        if self.result.is_some() {
            return Ok(false);
        }
        part.check()?;
        let e = Expected {
            seq_len: part.seq_len,
            message_len: part.message_len,
            checksum: part.checksum,
            fragment_len: part.data.len(),
        };
        match self.expected {
            None => {
                self.expected = Some(e);
                self.chooser = Some(FragmentChooser::new(e.seq_len as usize, e.checksum));
            }
            Some(x) if x != e => return Err(FountainError::Inconsistent),
            Some(_) => {}
        }
        let chooser = self.chooser.as_ref().expect("set with expected");
        let indexes = chooser.choose(part.seq_num);
        self.queue.push_back(Pending { indexes, data: part.data.clone() });
        while self.result.is_none() {
            let Some(p) = self.queue.pop_front() else { break };
            if p.indexes.len() == 1 {
                self.process_simple(p);
            } else {
                self.process_mixed(p);
            }
        }
        self.processed += 1;
        Ok(true)
    }

    fn process_simple(&mut self, p: Pending) {
        let index = p.indexes[0];
        if self.simple.contains_key(&index) {
            return;
        }
        let e = self.expected.expect("set before parts are queued");
        self.simple.insert(index, p.data.clone());
        if self.simple.len() == e.seq_len as usize {
            let mut message = Vec::with_capacity(e.seq_len as usize * e.fragment_len);
            for f in self.simple.values() {
                message.extend_from_slice(f);
            }
            message.truncate(e.message_len as usize);
            self.result =
                Some(if crc32(&message) == e.checksum { Ok(message) } else { Err(FountainError::InvalidChecksum) });
        } else {
            self.reduce_mixed(&p);
        }
    }

    fn process_mixed(&mut self, mut p: Pending) {
        if self.mixed.contains_key(&p.indexes) {
            return;
        }
        for (i, data) in &self.simple {
            reduce(&mut p, &[*i], data);
        }
        for (indexes, data) in &self.mixed {
            reduce(&mut p, indexes, data);
        }
        if p.indexes.len() == 1 {
            self.queue.push_back(p);
        } else {
            self.reduce_mixed(&p);
            // A sender can make up endless distinct mixtures; keeping a
            // bounded number of them still lets the simple parts finish
            // the message.
            let seq_len = self.expected.expect("set").seq_len as usize;
            if self.mixed.len() < 2 * seq_len + 16 {
                self.mixed.insert(p.indexes, p.data);
            }
        }
    }

    fn reduce_mixed(&mut self, by: &Pending) {
        let old = core::mem::take(&mut self.mixed);
        for (indexes, data) in old {
            let mut q = Pending { indexes, data };
            reduce(&mut q, &by.indexes, &by.data);
            if q.indexes.len() == 1 {
                self.queue.push_back(q);
            } else {
                self.mixed.insert(q.indexes, q.data);
            }
        }
    }

    /// The message once complete, or the checksum error.
    pub fn result(&self) -> Option<&Result<Vec<u8>, FountainError>> {
        self.result.as_ref()
    }

    /// Whether the decoder has finished, successfully or not.
    pub fn is_complete(&self) -> bool {
        self.result.is_some()
    }

    /// Number of fragments expected, once the first part has arrived.
    pub fn expected_fragments(&self) -> Option<usize> {
        self.expected.map(|e| e.seq_len as usize)
    }

    /// Number of distinct fragments recovered so far.
    pub fn received_fragments(&self) -> usize {
        self.simple.len()
    }

    /// Number of parts accepted.
    pub fn processed_parts(&self) -> usize {
        self.processed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_helpers() {
        assert!(strict_subset(&[1, 3], &[0, 1, 2, 3]));
        assert!(!strict_subset(&[1, 3], &[1, 3]));
        assert!(!strict_subset(&[1, 4], &[0, 1, 2, 3]));
        assert!(strict_subset(&[], &[0]));
        assert_eq!(difference(&[0, 1, 2, 3], &[1, 3]), vec![0, 2]);
    }

    #[test]
    fn part_checks() {
        let ok = Part { seq_num: 1, seq_len: 3, message_len: 25, checksum: 0, data: vec![0; 10] };
        assert!(ok.check().is_ok());
        let bad = |f: fn(&mut Part)| {
            let mut p = ok.clone();
            f(&mut p);
            p.check()
        };
        assert_eq!(bad(|p| p.seq_num = 0), Err(FountainError::InvalidPart));
        assert_eq!(bad(|p| p.seq_len = 2), Err(FountainError::InvalidPart));
        assert_eq!(bad(|p| p.seq_len = 4), Err(FountainError::InvalidPart));
        assert_eq!(bad(|p| p.data.clear()), Err(FountainError::InvalidPart));
        assert_eq!(bad(|p| p.message_len = (MAX_MESSAGE_LEN + 1) as u32), Err(FountainError::TooLarge));
    }

    #[test]
    fn decoder_rejects_a_part_of_another_message() {
        let mut enc = Encoder::new(&[7u8; 100], 30, 10);
        let mut dec = Decoder::new();
        assert_eq!(dec.receive(&enc.next_part()), Ok(true));
        let mut other = enc.next_part();
        other.checksum ^= 1;
        assert_eq!(dec.receive(&other), Err(FountainError::Inconsistent));
    }
}
