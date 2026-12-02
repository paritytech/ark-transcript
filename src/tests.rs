use crate::{*, debug::TestVectorFakeRng};

/// Shorthand for the EVM-friendly Keccak-256 counter-mode transcript.
type KeccakTranscript = Transcript<CounterXofHasher<Keccak256>>;

fn run_transcript_v_witnesses<X: TranscriptXof>() {
    use ark_ed25519::Fr;

    // Check that the TranscriptRng is bound to the transcript and
    // the witnesses.  This is done by producing a sequence of
    // transcripts that diverge at different points and checking
    // that they produce different challenges.

    let protocol_label = b"test collisions";
    let commitment1 = b"commitment data 1";
    let commitment2 = b"commitment data 2";
    let witness1 = b"witness data 1";
    let witness2 = b"witness data 2";

    let mut t1: Transcript<X> = Transcript::new_labeled(protocol_label);
    let mut t2: Transcript<X> = Transcript::new_labeled(protocol_label);
    let mut t3: Transcript<X> = Transcript::new_labeled(protocol_label);
    let mut t4: Transcript<X> = Transcript::new_labeled(protocol_label);

    t1.write_bytes(commitment1);
    t2.write_bytes(commitment2);
    t3.write_bytes(commitment2);
    t4.write_bytes(commitment2);

    let mut r1 = t1.fork(b"witness").chain(witness1).witness(&mut TestVectorFakeRng);
    let mut r2 = t2.fork(b"witness").chain(witness1).witness(&mut TestVectorFakeRng);
    let mut r3 = t3.fork(b"witness").chain(witness2).witness(&mut TestVectorFakeRng);
    let mut r4 = t4.fork(b"witness").chain(witness2).witness(&mut TestVectorFakeRng);

    let s1: Fr = r1.read_uniform();
    let s2: Fr = r2.read_uniform();
    let s3: Fr = r3.read_uniform();
    let s4: Fr = r4.read_uniform();

    // Transcript t1 has different commitments than t2, t3, t4, so
    // it should produce distinct challenges from all of them.
    assert_ne!(s1, s2);
    assert_ne!(s1, s3);
    assert_ne!(s1, s4);

    // Transcript t2 has different witness variables from t3, t4,
    // so it should produce distinct challenges from all of them.
    assert_ne!(s2, s3);
    assert_ne!(s2, s4);

    // Transcripts t3 and t4 have the same commitments and
    // witnesses, so they should give different challenges only
    // based on the RNG. Checking that they're equal in the
    // presence of a bad RNG checks that the different challenges
    // above aren't because the RNG is accidentally different.
    assert_eq!(s3, s4);

    let s1: Fr = r1.read_reduce();
    let s2: Fr = r2.read_reduce();
    let s3: Fr = r3.read_reduce();
    let s4: Fr = r4.read_reduce();

    assert_ne!(s1, s2);
    assert_ne!(s1, s3);
    assert_ne!(s1, s4);

    assert_ne!(s2, s3);
    assert_ne!(s2, s4);

    assert_eq!(s3, s4);
}

#[test]
fn transcript_v_witnesses_shake128() {
    run_transcript_v_witnesses::<Shake128>();
}

#[test]
fn transcript_v_witnesses_keccak256() {
    run_transcript_v_witnesses::<CounterXofHasher<Keccak256>>();
}

fn run_accumulation<X: TranscriptXof>() {
    let protocol_label = b"test collisions";

    let mut t1: Transcript<X> = Transcript::new_labeled(protocol_label);
    let mut t2: Transcript<X> = Transcript::new_blank_accumulator();
    t2.label(protocol_label);

    let commitment1 = b"commitment data 1";
    let commitment2 = b"commitment data 2";

    t1.write_bytes(commitment1);
    t2.write_bytes(commitment1);

    t1.seperate();
    let v = t2.accumulator_finalize();
    let mut t3: Transcript<X> = Transcript::from_accumulation(v);

    t1.write_bytes(commitment2);
    t3.write_bytes(commitment2);

    let c1: [u8; 32] = t1.challenge(b"challenge").read_byte_array();
    let c2: [u8; 32] = t3.challenge(b"challenge").read_byte_array();
    assert_eq!(c1, c2);
}

#[test]
fn accumulation_shake128() {
    run_accumulation::<Shake128>();
}

#[test]
fn accumulation_keccak256() {
    run_accumulation::<CounterXofHasher<Keccak256>>();
}

fn run_challenge_in_accumulation<X: TranscriptXof>() {
    let mut t1: Transcript<X> = Transcript::new_blank_accumulator();
    let mut t2: Transcript<X> = Transcript::new_blank_accumulator();

    let commitment1 = b"commitment data 1";
    let commitment2 = b"commitment data 2";

    t1.write_bytes(commitment1);
    t2.write_bytes(commitment1);

    t1.write_bytes(commitment2);
    t2.write_bytes(commitment2);

    let acc = t2.accumulator_finalize();
    let mut t3: Transcript<X> = Transcript::from_accumulation(acc);

    let c1: [u8; 32] = t1.challenge(b"challenge").read_byte_array();
    let c2: [u8; 32] = t3.challenge(b"challenge").read_byte_array();

    assert_eq!(c1, c2);
}

#[test]
fn challenge_in_accumulation_shake128() {
    run_challenge_in_accumulation::<Shake128>();
}

#[test]
fn challenge_in_accumulation_keccak256() {
    run_challenge_in_accumulation::<CounterXofHasher<Keccak256>>();
}

/// Sanity check that the two XOFs don't accidentally produce the same
/// stream — they shouldn't, but it would be a very bad day if they did.
#[test]
fn shake128_and_keccak256_differ() {
    let label = b"same label";
    let mut ts: Transcript = Transcript::new_labeled(label); //default to Shake128
    let mut tk: KeccakTranscript = Transcript::new_labeled(label);
    let cs: [u8; 32] = ts.challenge(b"c").read_byte_array();
    let ck: [u8; 32] = tk.challenge(b"c").read_byte_array();
    assert_ne!(cs, ck);
}

/// `read_u128` and `read_u128_be` draw the same 16 bytes from the challenge
/// stream; the BE and LE interpretations of those bytes are byte-reversed
/// representations of each other.
fn run_u128_le_vs_be<X: TranscriptXof>() {
    let mut t1: Transcript<X> = Transcript::new_labeled(b"u128-endian-test");
    t1.write_bytes(b"public input");
    let mut t2 = t1.clone();
    let le = t1.challenge(b"c").read_u128();
    let be = t2.challenge(b"c").read_u128_be();
    assert_eq!(le.swap_bytes(), be);
    assert_eq!(le.to_le_bytes(), be.to_be_bytes());
}

#[test]
fn u128_le_vs_be_shake128() { run_u128_le_vs_be::<Shake128>(); }

#[test]
fn u128_le_vs_be_keccak256() { run_u128_le_vs_be::<CounterXofHasher<Keccak256>>(); }

/// The `KeccakTranscript` alias is the intended EVM-friendly entry point.
/// This test that it actually functions.
#[test]
fn keccak_transcript_actually_generate_different_output() {
    let mut t: KeccakTranscript = Transcript::new_labeled(b"evm-test");
    t.write_bytes(b"public input");
    let c1: [u8; 32] = t.challenge(b"challenge-1").read_byte_array();
    t.write_bytes(b"more data");
    let c2: [u8; 32] = t.challenge(b"challenge-2").read_byte_array();
    assert_ne!(c1, c2);
    //even with no append re-squeezing gives a fresh output
    let c3: [u8; 32] = t.challenge(b"challenge-2").read_byte_array();
    assert_ne!(c2, c3);

}
