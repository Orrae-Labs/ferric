#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Instant;

use ferric_http_ratelimit::fuzz::TokenBucketRegistry;

struct KeyCounts {
    key: String,
    attempts: AtomicUsize,
    successes: AtomicUsize,
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    let threads = usize::from(u.arbitrary::<u8>().unwrap_or_default()) % 32 + 1;

    let num_keys = usize::from(u.arbitrary::<u8>().unwrap_or_default()) % 8 + 1;

    let num_ops = usize::from(u.arbitrary::<u16>().unwrap_or_default()) % 1000 + 1;

    let capacity = u.arbitrary::<u16>().unwrap_or_default() % 20 + 1;

    let refill_rate = 0.0_f64;
    let ttl_secs = 60u64;
    let max_buckets = std::cmp::max(10, num_keys * 2);

    let registry =
        TokenBucketRegistry::new(u64::from(capacity), refill_rate, ttl_secs, max_buckets);

    let counts: Vec<KeyCounts> = (0..num_keys)
        .map(|index| KeyCounts {
            key: format!("key-{index}"),
            attempts: AtomicUsize::new(0),
            successes: AtomicUsize::new(0),
        })
        .collect();

    let ops_per_thread = std::cmp::max(1, num_ops / threads);

    thread::scope(|scope| {
        for thread_id in 0..threads {
            let (registry, counts) = (&registry, &counts);
            let start_op = thread_id * ops_per_thread;
            let end_op = if thread_id == threads - 1 {
                num_ops
            } else {
                std::cmp::min(start_op + ops_per_thread, num_ops)
            };

            scope.spawn(move || {
                let op_count = end_op.saturating_sub(start_op);
                let from_start = counts.iter().cycle().skip(start_op % num_keys);
                for count in from_start.take(op_count) {
                    let now = Instant::now();
                    if let Some(bucket) = registry.get_or_create(&count.key, now) {
                        count.attempts.fetch_add(1, Ordering::SeqCst);
                        if bucket.try_consume(1, now) {
                            count.successes.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });

    // With no refill and room for every key's bucket, each bucket admits
    // exactly its first `capacity` requests.
    let capacity = usize::from(capacity);
    for count in &counts {
        let key = &count.key;
        let attempts = count.attempts.load(Ordering::SeqCst);
        let total_successes = count.successes.load(Ordering::SeqCst);
        assert_eq!(
            total_successes,
            capacity.min(attempts),
            "key '{key}': {total_successes} successes for {attempts} attempts with capacity {capacity}"
        );
    }
});
