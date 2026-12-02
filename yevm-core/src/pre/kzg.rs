//! KZG point evaluation (EIP-4844). Native builds verify on blst, with the pairing's two fixed
//! points precomputed; the browser and ESP32 builds with kzg-rs.

/// KZG point evaluation (precompile 0x0A) - EIP-4844
/// Input: versioned_hash (32) || z (32) || y (32) || commitment (48) || proof (48)
/// = 192 bytes total
/// Gas: 50000
pub fn point_evaluation(input: &[u8], gas_limit: i64) -> (bool, Vec<u8>, i64) {
    const GAS: i64 = 50_000;
    if GAS > gas_limit {
        return (false, vec![], gas_limit);
    }
    if input.len() != 192 {
        return (false, vec![], gas_limit);
    }

    let versioned_hash = &input[0..32];
    let z = &input[32..64];
    let y = &input[64..96];
    let commitment = &input[96..144];
    let proof = &input[144..192];

    // Verify that versioned_hash == SHA256(commitment) with first byte replaced by 0x01
    let commitment_hash = sha2_hash(commitment);
    if versioned_hash[0] != 0x01 || versioned_hash[1..] != commitment_hash[1..] {
        return (false, vec![], gas_limit);
    }

    let proved = verify(
        commitment.try_into().unwrap(),
        z.try_into().unwrap(),
        y.try_into().unwrap(),
        proof.try_into().unwrap(),
    );
    if !proved {
        return (false, vec![], gas_limit);
    }
    // FIELD_ELEMENTS_PER_BLOB (4096) ++ BLS_MODULUS.
    let mut out = vec![0u8; 64];
    out[30] = 0x10;
    out[32..64].copy_from_slice(&BLS_MODULUS);
    (true, out, GAS)
}

fn sha2_hash(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

/// The BLS12-381 scalar field modulus, big-endian.
const BLS_MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

#[cfg(not(any(target_arch = "wasm32", target_os = "espidf")))]
pub(super) use native::{load as load_settings, verify};

/// The proof check on blst.
///
/// The specification checks `e(C - [y]G1, -G2) · e(π, [τ]G2 - [z]G2) == 1`. That takes a
/// multiplication in G2 and a Miller loop over a G2 point that is new in every call. Since
/// `e(π, -[z]G2) == e([z]π, -G2)`, the same check is
///
/// `e(C - [y]G1 + [z]π, -G2) · e(π, [τ]G2) == 1`
///
/// where both G2 points are constants: their Miller loop lines are computed once, and a call
/// works in G1 only (a third faster than c-kzg's check of the first form, which is what evm2
/// runs when it is built with c-kzg, as reth builds it). evm2's blst backend checks the proof
/// this way; this follows it.
#[cfg(not(any(target_arch = "wasm32", target_os = "espidf")))]
mod native {
    use blst::{
        BLS12_381_G1, BLS12_381_NEG_G2, BLST_ERROR, blst_final_exp, blst_fp, blst_fp_add,
        blst_fp_cneg, blst_fp_mul, blst_fp6, blst_fp12, blst_fp12_conjugate, blst_fp12_is_one,
        blst_fp12_mul_by_xy00z0, blst_fp12_one, blst_fp12_sqr, blst_p1, blst_p1_add_or_double,
        blst_p1_add_or_double_affine, blst_p1_affine, blst_p1_affine_in_g1, blst_p1_affine_is_inf,
        blst_p1_cneg, blst_p1_double, blst_p1_from_affine, blst_p1_mult, blst_p1_to_affine,
        blst_p1_uncompress, blst_p1s_mult_wbits, blst_p1s_mult_wbits_precompute, blst_p2_affine,
        blst_p2_uncompress, blst_precompute_lines, blst_scalar, blst_scalar_fr_check,
        blst_scalar_from_bendian,
    };
    use std::sync::OnceLock;

    /// `[τ]G2` of the Ethereum KZG ceremony, compressed: the second G2 point of the mainnet
    /// trusted setup (`g2_monomial[1]` in the consensus specifications' `trusted_setup_4096`).
    const TAU_G2: [u8; 96] = alloy_primitives::hex!(
        "b5bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d2914e5870cb452d2afaaab24f3499f72185cbfee53492714734429b7b38608e23926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2"
    );

    /// The lines of a G2 point's Miller loop, as `blst_precompute_lines` writes them.
    type Lines = [blst_fp6; 68];

    /// `[y]G1` is the sum of `[y_i][2^(32i)]G1` over the eight 32-bit chunks `y_i` of `y`: a
    /// multiplication of eight fixed points by short scalars, from a table of their multiples.
    const CHUNKS: usize = 8;
    const CHUNK_BITS: usize = 256 / CHUNKS;
    /// The window of that multiplication, in bits.
    const WINDOW: usize = 6;
    /// The points `blst_p1s_mult_wbits_precompute` writes for `CHUNKS` points.
    const TABLE: usize = CHUNKS << (WINDOW - 1);

    /// What every call uses and none changes.
    struct Fixed {
        /// The multiples of `[2^(32i)]G1` that `blst_p1s_mult_wbits` reads.
        g1: [blst_p1_affine; TABLE],
        /// The lines of `-G2` and of `[τ]G2`.
        lines: [Lines; 2],
    }

    fn fixed() -> &'static Fixed {
        static FIXED: OnceLock<Box<Fixed>> = OnceLock::new();
        FIXED.get_or_init(|| {
            let mut bases = [blst_p1_affine::default(); CHUNKS];
            let mut power = blst_p1::default();
            let mut tau = blst_p2_affine::default();
            let mut fixed = Box::new(Fixed {
                g1: [blst_p1_affine::default(); TABLE],
                lines: [[blst_fp6::default(); 68]; 2],
            });
            // SAFETY: every pointer is to a value of the type blst expects, valid for the call.
            // `blst_p2_uncompress` reads 96 bytes, the length of `TAU_G2`. The table holds the
            // `CHUNKS << (WINDOW - 1)` points that the precomputation writes for `CHUNKS`
            // points, and each `Lines` the 68 values that `blst_precompute_lines` writes. blst
            // lets an output be one of the inputs.
            unsafe {
                let power = &raw mut power;
                blst_p1_from_affine(power, &BLS12_381_G1);
                for base in &mut bases {
                    blst_p1_to_affine(base, power);
                    for _ in 0..CHUNK_BITS {
                        blst_p1_double(power, power);
                    }
                }
                let bases = bases.each_ref().map(core::ptr::from_ref);
                blst_p1s_mult_wbits_precompute(
                    fixed.g1.as_mut_ptr(),
                    WINDOW,
                    bases.as_ptr(),
                    CHUNKS,
                );
                let read = blst_p2_uncompress(&mut tau, TAU_G2.as_ptr());
                assert!(
                    read == BLST_ERROR::BLST_SUCCESS,
                    "the trusted setup's G2 point is a valid constant"
                );
                blst_precompute_lines(fixed.lines[0].as_mut_ptr(), &BLS12_381_NEG_G2);
                blst_precompute_lines(fixed.lines[1].as_mut_ptr(), &tau);
            }
            fixed
        })
    }

    /// Computes the fixed tables unless they are computed (well under a millisecond).
    pub fn load() {
        fixed();
    }

    /// Whether `proof` shows that the polynomial committed to by `commitment` is `y` at `z`.
    pub fn verify(commitment: &[u8; 48], z: &[u8; 32], y: &[u8; 32], proof: &[u8; 48]) -> bool {
        let (Some(commitment), Some(z), Some(y), Some(proof)) =
            (point(commitment), scalar(z), scalar(y), point(proof))
        else {
            return false;
        };
        let fixed = fixed();
        let left = combined(&fixed.g1, &commitment, &proof, &z, &y);
        pairings_cancel([(&left, &fixed.lines[0]), (&proof, &fixed.lines[1])])
    }

    /// The G1 point with this compressed form, if it is one: a canonical encoding of a point
    /// on the curve (which is what decompression accepts) that is in the subgroup. The point at
    /// infinity is one.
    fn point(bytes: &[u8; 48]) -> Option<blst_p1_affine> {
        let mut point = blst_p1_affine::default();
        // SAFETY: `blst_p1_uncompress` reads 48 bytes, the length of `bytes`, and the checks
        // read the point it wrote.
        let valid = unsafe {
            blst_p1_uncompress(&mut point, bytes.as_ptr()) == BLST_ERROR::BLST_SUCCESS
                && (blst_p1_affine_is_inf(&point) || blst_p1_affine_in_g1(&point))
        };
        valid.then_some(point)
    }

    /// The scalar with these 32 big-endian bytes, if it is below the group order.
    fn scalar(bytes: &[u8; 32]) -> Option<blst_scalar> {
        let mut scalar = blst_scalar::default();
        // SAFETY: `blst_scalar_from_bendian` reads 32 bytes, the length of `bytes`.
        let canonical = unsafe {
            blst_scalar_from_bendian(&mut scalar, bytes.as_ptr());
            blst_scalar_fr_check(&scalar)
        };
        canonical.then_some(scalar)
    }

    /// `commitment - [y]G1 + [z]proof`.
    fn combined(
        table: &[blst_p1_affine; TABLE],
        commitment: &blst_p1_affine,
        proof: &blst_p1_affine,
        z: &blst_scalar,
        y: &blst_scalar,
    ) -> blst_p1_affine {
        let mut sum = blst_p1::default();
        let mut point = blst_p1::default();
        let mut scaled = blst_p1::default();
        let mut combined = blst_p1_affine::default();
        // The chunks of `y`: a scalar is 32 bytes, least significant first, so its chunks lie
        // one after another, and a null after the pointer to the first says so.
        let chunks = [y.b.as_ptr(), core::ptr::null()];
        // SAFETY: every pointer is to a value of the type blst expects, valid for the call.
        // `table` is what `blst_p1s_mult_wbits_precompute` wrote for `CHUNKS` points and this
        // window; `chunks` points to `CHUNKS` scalars of `CHUNK_BITS` bits each (the 32 bytes
        // of `y`), and with a null scratch pointer blst takes its scratch space from the stack.
        // `blst_p1_mult` reads 255 bits of `z`, within its 32 bytes. blst lets an output be one
        // of the inputs, and its additions take the point at infinity on either side.
        unsafe {
            let sum = &raw mut sum;
            blst_p1s_mult_wbits(
                sum,
                table.as_ptr(),
                WINDOW,
                CHUNKS,
                chunks.as_ptr(),
                CHUNK_BITS,
                core::ptr::null_mut(),
            );
            blst_p1_cneg(sum, true);
            blst_p1_add_or_double_affine(sum, sum, commitment);
            blst_p1_from_affine(&mut point, proof);
            blst_p1_mult(&mut scaled, &point, z.b.as_ptr(), 255);
            blst_p1_add_or_double(sum, sum, &scaled);
            blst_p1_to_affine(&mut combined, sum);
        }
        combined
    }

    /// Whether the pairings of each G1 point with the G2 point of its lines multiply to one.
    ///
    /// This is blst's `miller_loop_lines` for two pairs at once, which squares the accumulated
    /// value once per step instead of once per pair, and then the final exponentiation.
    fn pairings_cancel(pairs: [(&blst_p1_affine, &Lines); 2]) -> bool {
        // What a line is evaluated with at a G1 point (x, y): -2x and 2y. A point at infinity
        // has none: its pairing is one, and it is left out.
        let pairs = pairs.map(|(point, lines)| {
            let (mut x, mut y) = (blst_fp::default(), blst_fp::default());
            // SAFETY: every pointer is to a value of the type blst expects, valid for the
            // call; blst lets an output be one of the inputs.
            unsafe {
                if blst_p1_affine_is_inf(point) {
                    return None;
                }
                let x = &raw mut x;
                blst_fp_add(x, &point.x, &point.x);
                blst_fp_cneg(x, x, true);
                blst_fp_add(&mut y, &point.y, &point.y);
            }
            Some((x, y, lines))
        });
        // SAFETY: `blst_fp12_one` returns a pointer to a constant of blst's.
        let mut f = unsafe { *blst_fp12_one() };
        let mut out = blst_fp12::default();
        for step in 0..68 {
            // Lines 1, 4, 8, 18 and 51 are of an addition, the others of a doubling, which
            // squares the value first; the first doubling starts from one.
            let doubles = !matches!(step, 0 | 1 | 4 | 8 | 18 | 51);
            // SAFETY: every pointer is to a value of the type blst expects, valid for the
            // call; blst lets an output be one of the inputs.
            unsafe {
                let f = &raw mut f;
                if doubles {
                    blst_fp12_sqr(f, f);
                }
                for (x, y, lines) in pairs.iter().flatten() {
                    let mut line = lines[step];
                    for (part, by) in [(1, x), (2, y)] {
                        for half in 0..2 {
                            let fp = &raw mut line.fp2[part].fp[half];
                            blst_fp_mul(fp, fp, by);
                        }
                    }
                    blst_fp12_mul_by_xy00z0(f, f, &line);
                }
            }
        }
        // SAFETY: as above. The conjugate accounts for the curve's negative parameter.
        unsafe {
            blst_fp12_conjugate(&mut f);
            blst_final_exp(&mut out, &f);
            blst_fp12_is_one(&out)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::verify;
        use c_kzg::{Blob, Bytes32, Bytes48, KzgSettings, ethereum_kzg_settings};

        /// The group order, big-endian.
        const ORDER: [u8; 32] = super::super::BLS_MODULUS;

        struct Rng(u64);

        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }

            /// A scalar below the group order (its top byte is below the order's).
            fn scalar(&mut self) -> [u8; 32] {
                let mut bytes = [0u8; 32];
                for chunk in bytes.chunks_mut(8) {
                    chunk.copy_from_slice(&self.next().to_be_bytes());
                }
                bytes[0] %= ORDER[0];
                bytes
            }

            fn blob(&mut self) -> Blob {
                let mut bytes = vec![0u8; c_kzg::BYTES_PER_BLOB];
                for element in bytes.chunks_mut(32) {
                    element.copy_from_slice(&self.scalar());
                }
                Blob::from_bytes(&bytes).expect("a blob's length")
            }
        }

        /// c-kzg's verdict, with an input it rejects as invalid counted as not proved (as the
        /// precompile counts it).
        fn reference(
            settings: &KzgSettings,
            commitment: &[u8; 48],
            z: &[u8; 32],
            y: &[u8; 32],
            proof: &[u8; 48],
        ) -> bool {
            settings
                .verify_kzg_proof(
                    &Bytes48::new(*commitment),
                    &Bytes32::new(*z),
                    &Bytes32::new(*y),
                    &Bytes48::new(*proof),
                )
                .unwrap_or(false)
        }

        /// A commitment to `blob`, a point, the blob's value there and the proof of it.
        fn proved(
            settings: &KzgSettings,
            blob: &Blob,
            z: [u8; 32],
        ) -> ([u8; 48], [u8; 32], [u8; 32], [u8; 48]) {
            let commitment = settings.blob_to_kzg_commitment(blob).expect("a blob");
            let (proof, y) = settings
                .compute_kzg_proof(blob, &Bytes32::new(z))
                .expect("a blob and a scalar");
            (
                commitment.to_bytes().into_inner(),
                z,
                y.as_slice().try_into().expect("32 bytes"),
                proof.to_bytes().into_inner(),
            )
        }

        #[test]
        fn verdicts_match_c_kzg() {
            let settings = ethereum_kzg_settings(0);
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
            let infinity = {
                let mut bytes = [0u8; 48];
                bytes[0] = 0xc0;
                bytes
            };
            // A blob of one value is a constant polynomial, whose proofs are the point at
            // infinity; a blob of zeros also commits to the point at infinity.
            let constant = |value: u8| {
                let mut bytes = vec![0u8; c_kzg::BYTES_PER_BLOB];
                for element in bytes.chunks_mut(32) {
                    element[31] = value;
                }
                Blob::from_bytes(&bytes).expect("a blob's length")
            };
            let mut blobs = vec![constant(0), constant(5)];
            blobs.extend((0..4).map(|_| rng.blob()));
            let cases: Vec<_> = blobs
                .iter()
                .map(|blob| proved(settings, blob, rng.scalar()))
                .collect();
            assert_eq!(cases[0].0, infinity);
            assert_eq!(cases[0].3, infinity);
            assert_eq!(cases[1].3, infinity);

            let mut checked = 0;
            let mut check =
                |commitment: &[u8; 48], z: &[u8; 32], y: &[u8; 32], proof: &[u8; 48]| {
                    let expected = reference(settings, commitment, z, y, proof);
                    assert_eq!(
                        verify(commitment, z, y, proof),
                        expected,
                        "commitment {commitment:02x?} z {z:02x?} y {y:02x?} proof {proof:02x?}"
                    );
                    checked += 1;
                    expected
                };
            for (index, &(commitment, z, y, proof)) in cases.iter().enumerate() {
                assert!(check(&commitment, &z, &y, &proof), "a proof c-kzg computed");
                // Another value, another point, and the proof and commitment of another blob.
                let other = cases[(index + 1) % cases.len()];
                let (mut wrong_y, mut wrong_z) = (y, z);
                wrong_y[31] ^= 1;
                wrong_z[31] ^= 1;
                assert!(!check(&commitment, &z, &wrong_y, &proof));
                check(&commitment, &wrong_z, &y, &proof);
                check(&commitment, &z, &y, &other.3);
                check(&other.0, &z, &y, &proof);
                check(&proof, &z, &y, &commitment);
                check(&commitment, &y, &z, &proof);
                check(&infinity, &z, &y, &proof);
                check(&commitment, &z, &y, &infinity);
                check(&infinity, &z, &[0; 32], &infinity);
                // Scalars at and above the group order.
                let mut above = ORDER;
                above[31] += 1;
                for scalar in [ORDER, above, [0xff; 32]] {
                    assert!(!check(&commitment, &scalar, &y, &proof));
                    assert!(!check(&commitment, &z, &scalar, &proof));
                }
                // Encodings of a point that are not canonical: without the compression flag,
                // with the infinity flag on a point, with the sign flag on infinity, and a
                // coordinate above the field's modulus.
                let mut flags = Vec::new();
                for flip in [0x80, 0x40, 0x20] {
                    let mut bytes = commitment;
                    bytes[0] ^= flip;
                    flags.push(bytes);
                }
                flags.push([0xff; 48]);
                let mut signed_infinity = infinity;
                signed_infinity[0] |= 0x20;
                flags.push(signed_infinity);
                for bytes in &flags {
                    check(bytes, &z, &y, &proof);
                    check(&commitment, &z, &y, bytes);
                }
            }
            // Points on the curve that are not in the subgroup (nearly every point on the
            // curve), and x coordinates that are not on the curve.
            let (mut outside, mut off_curve) = (0, 0);
            let (commitment, z, y, proof) = cases[2];
            while outside < 8 || off_curve < 8 {
                let mut bytes = [0u8; 48];
                for chunk in bytes.chunks_mut(8) {
                    chunk.copy_from_slice(&rng.next().to_be_bytes());
                }
                // Compressed, not infinity, below the modulus (whose top byte is 0x1a), and
                // with either sign.
                let (sign, top) = (bytes[0] & 0x20, bytes[0] & 0x1f);
                bytes[0] = 0x80 | sign | (top % 0x1a);
                let mut point = blst::blst_p1_affine::default();
                // SAFETY: `blst_p1_uncompress` reads 48 bytes, the length of `bytes`.
                let read = unsafe { blst::blst_p1_uncompress(&mut point, bytes.as_ptr()) };
                if read == blst::BLST_ERROR::BLST_SUCCESS {
                    outside += 1;
                } else {
                    off_curve += 1;
                }
                assert!(!check(&bytes, &z, &y, &proof));
                assert!(!check(&commitment, &z, &y, &bytes));
            }
            assert!(checked >= 188, "{checked} checks");
        }

        /// c-kzg's `verify_kzg_proof_case_correct_proof_4_4`.
        #[test]
        fn a_known_proof_verifies() {
            let commitment = alloy_primitives::hex!(
                "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7"
            );
            let z = alloy_primitives::hex!(
                "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"
            );
            let y = alloy_primitives::hex!(
                "1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9"
            );
            let proof = alloy_primitives::hex!(
                "a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c"
            );
            assert!(verify(&commitment, &z, &y, &proof));
        }

        /// Prints the time of a check here and in c-kzg:
        /// `cargo test --release -p yevm-core kzg_speed -- --ignored --nocapture`.
        #[test]
        #[ignore]
        fn kzg_speed() {
            let settings = ethereum_kzg_settings(0);
            let mut rng = Rng(7);
            let (commitment, z, y, proof) = proved(settings, &rng.blob(), rng.scalar());
            super::load();
            const RUNS: u32 = 2000;
            let start = std::time::Instant::now();
            for _ in 0..RUNS {
                assert!(std::hint::black_box(verify(&commitment, &z, &y, &proof)));
            }
            let here = start.elapsed() / RUNS;
            let start = std::time::Instant::now();
            for _ in 0..RUNS {
                assert!(std::hint::black_box(reference(
                    settings,
                    &commitment,
                    &z,
                    &y,
                    &proof
                )));
            }
            let there = start.elapsed() / RUNS;
            println!("point evaluation: {here:?} here, {there:?} in c-kzg");
        }
    }
}

#[cfg(any(target_arch = "wasm32", target_os = "espidf"))]
static SETTINGS: std::sync::LazyLock<kzg_rs::KzgSettings> = std::sync::LazyLock::new(|| {
    kzg_rs::KzgSettings::load_trusted_setup_file().expect("failed to load KZG trusted setup")
});

/// Loads the trusted setup unless it is loaded.
#[cfg(any(target_arch = "wasm32", target_os = "espidf"))]
pub(super) fn load_settings() {
    std::sync::LazyLock::force(&SETTINGS);
}

#[cfg(any(target_arch = "wasm32", target_os = "espidf"))]
fn verify(commitment: &[u8; 48], z: &[u8; 32], y: &[u8; 32], proof: &[u8; 48]) -> bool {
    use kzg_rs::{Bytes32, Bytes48, KzgProof};
    let (Ok(commitment), Ok(z), Ok(y), Ok(proof)) = (
        Bytes48::from_slice(commitment),
        Bytes32::from_slice(z),
        Bytes32::from_slice(y),
        Bytes48::from_slice(proof),
    ) else {
        return false;
    };
    KzgProof::verify_kzg_proof(&commitment, &z, &y, &proof, &SETTINGS).unwrap_or(false)
}
