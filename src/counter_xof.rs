// -*- mode: rust; -*-
//
// Copyright (c) 2026 Parity Technologies
//
// Counter-mode XOF wrapper around a fixed-output [`Digest`].
//
// Lets a fixed-output hash (e.g. [`sha3::Keccak256`]) be used as a drop-in
// replacement for a native XOF like [`sha3::Shake128`] inside a `Transcript`.
//
// The motivation is EVM verification: `keccak256` is a Solidity precompile,
// so instantiating `CounterXofHasher<Keccak256>` gives a transcript whose
// output stream can be reproduced on-chain cheaply.
//
use digest::{Digest, ExtendableOutput, Output, OutputSizeUser, Update, XofReader};

/// Absorbing-phase of XoF for a counter-mode XOF built on `D`.
///
/// Forwards [`Update`] to the inner hasher.
///
/// [`finalize_xof`](ExtendableOutput::finalize_xof):
///   consumes `self`,
///   computes `seed = H(absorbed)`, and
///   returns a [`CounterXofReader`] (which can emits an arbitrary byte stream.)
///
/// Instantiate as `CounterXofHasher<Keccak256>` for the EVM-friendly variant.
#[derive(Clone)]
pub struct CounterXofHasher<D: Digest + Default + Update + Clone>(D);

impl<D: Digest + Default + Update + Clone> Default for CounterXofHasher<D> {
    fn default() -> Self {
        Self(D::default())
    }
}

impl<D: Digest + Default + Update + Clone> Update for CounterXofHasher<D> {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
}

impl<D: Digest + Default + Update + Clone> ExtendableOutput for CounterXofHasher<D> {
    type Reader = CounterXofReader<D>;
    fn finalize_xof(self) -> Self::Reader {
        let out_size = <D as OutputSizeUser>::output_size();
        CounterXofReader {
            seed: self.0.finalize(),
            counter: 0,
            buf: Output::<D>::default(),
            buf_pos: out_size, // sentinel: forces refill on first read
        }
    }
}

/// Squeezing-phase XOF reader for the counter-mode construction.
///
/// Emits `output_size` bytes per hash call, computed as
/// `H(seed || counter_word)` where `counter_word` is a 32-byte word with
/// the BE u64 counter right-aligned in bytes `[24..32]`.
pub struct CounterXofReader<D: Digest + Default + Update + Clone> {
    seed: Output<D>,
    counter: u64,
    buf: Output<D>,
    buf_pos: usize,
}

impl<D: Digest + Default + Update + Clone> XofReader for CounterXofReader<D> {
    fn read(&mut self, dest: &mut [u8]) {
        let out_size = <D as OutputSizeUser>::output_size();
        for byte in dest.iter_mut() {
            if self.buf_pos >= out_size {
                let mut counter_word = [0u8; 32];
                counter_word[24..32].copy_from_slice(&self.counter.to_be_bytes());
                let mut h = D::default();
                Update::update(&mut h, self.seed.as_ref());
                Update::update(&mut h, &counter_word);
                self.buf = h.finalize();
                self.counter = self.counter.wrapping_add(1);
                self.buf_pos = 0;
            }
            *byte = self.buf[self.buf_pos];
            self.buf_pos += 1;
        }
    }
}
