#![no_main]

use ferric_core::cast::{i64_to_f64, u64_to_f64};
use ferric_observability_otlp::fuzz::{EXPO_MAX_SCALE, EXPO_MIN_SCALE, ExpoHistogram};
use libfuzzer_sys::fuzz_target;

/// `SplitMix64` step so the value stream is a deterministic function of the
/// fuzzer input.
const fn splitmix64(state: &mut u64) -> u64 {
    const PHI: u64 = 0x9E37_79B9_7F4A_7C15;
    *state = state.wrapping_add(PHI);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seed_from(data: &[u8]) -> u64 {
    let mut seed = 0x853C_49E6_748F_EA9B;
    for (&byte, rotation) in data.iter().zip((0..u64::BITS).cycle()) {
        seed ^= u64::from(byte).rotate_left(rotation);
    }
    seed
}

/// Derive one measurement from the PRNG state.
fn next_value(state: &mut u64) -> f64 {
    let raw = splitmix64(state);
    match raw & 3 {
        // Arbitrary bit pattern: NaN / infinities / subnormals included.
        0 => f64::from_bits(raw),
        // Huge integer scale.
        1 => i64_to_f64(raw.cast_signed()),
        // A mantissa in [0, 1) scaled by 2^e with e in [-32, 32].
        2 => {
            let mantissa = u64_to_f64(splitmix64(state) >> 11) / 2f64.powi(53);
            let [_, exponent_byte, ..] = raw.to_le_bytes();
            let exponent = i32::from(exponent_byte % 65) - 32;
            mantissa * 2f64.powi(exponent)
        }
        // Signed huge values from two draws.
        _ => i64_to_f64(raw.cast_signed()) * i64_to_f64(splitmix64(state).cast_signed()),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut state = seed_from(data);

    let mut hist = ExpoHistogram::new();
    let mut zeros = 0u64;
    let calls = 1 + state % 256;
    for _ in 0..calls {
        let value = next_value(&mut state);
        if value.abs() == 0.0 {
            zeros += 1;
        }
        hist.record(value);
    }

    let point = hist.to_proto(vec![], 0, 0, vec![]);
    assert!(
        point.positive.is_some() && point.negative.is_some(),
        "positive and negative buckets are always exported"
    );
    let in_buckets: u64 = point
        .positive
        .iter()
        .chain(&point.negative)
        .flat_map(|buckets| &buckets.bucket_counts)
        .sum();
    assert_eq!(
        point.count,
        zeros + in_buckets,
        "count must equal zero_count plus bucket counts"
    );
    assert!(
        (i32::from(EXPO_MIN_SCALE)..=i32::from(EXPO_MAX_SCALE)).contains(&point.scale),
        "scale {} out of bounds",
        point.scale
    );

    if point.count > 0 {
        assert!(
            point.min.is_some() && point.max.is_some() && point.sum.is_some(),
            "min, max and sum are set when count > 0"
        );
    }
    if point.count > 0
        && let (Some(min), Some(max), Some(sum)) = (point.min, point.max, point.sum)
    {
        assert!(min <= max, "min {min} > max {max}");
        let mean = sum / u64_to_f64(point.count);
        if min.is_finite() && max.is_finite() && mean.is_finite() {
            let epsilon = 1e-9 * max.abs().max(1.0);
            assert!(
                mean + epsilon >= min && mean - epsilon <= max,
                "mean {mean} outside [{min}, {max}]"
            );
        }
    }
});
