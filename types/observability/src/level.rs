//! Levels: numbers that go up and down, such as the requests in progress.
//!
//! A level is not sent as events. Every part of it is held by a [`LevelGuard`]
//! for as long as it counts, and the backends read the sum when they export it,
//! like an observable `UpDownCounter` of `OpenTelemetry`. The order of changes
//! and a full event queue therefore do not matter, a target that a reload adds
//! has the right level at once, and what is gone leaves the metrics.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use ferric_core::config::ServerConfigurationBlock;
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;

use crate::MetricAttributeValue;

type Attributes = Vec<(&'static str, MetricAttributeValue)>;

/// A metric whose value is a level.
#[derive(Debug, PartialEq, Eq)]
pub struct LevelMetric {
    pub name: &'static str,
    pub unit: &'static str,
    pub description: &'static str,
}

/// What stays of a level once nothing holds a part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LevelEnd {
    /// A level of 0, for as long as the configuration is in use. For metrics
    /// with few different attributes.
    Zero,
    /// Nothing. For metrics whose attributes name something that can go away.
    Gone,
}

/// The identity of a time series.
#[derive(Debug)]
struct SeriesKey {
    name: &'static str,
    attributes: Attributes,
}

/// An attribute value in a form that has a total equality.
#[derive(PartialEq, Eq, Hash)]
enum Identity<'a> {
    Text(&'a str),
    Bool(bool),
    Integer(i64),
    FloatBits(u64),
}

impl SeriesKey {
    fn identity(&self) -> impl Iterator<Item = (&'static str, Identity<'_>)> {
        self.attributes.iter().map(|(name, value)| {
            let value = match value {
                MetricAttributeValue::String(text) => Identity::Text(text),
                MetricAttributeValue::StaticStr(text) => Identity::Text(text),
                MetricAttributeValue::Bool(value) => Identity::Bool(*value),
                MetricAttributeValue::I64(value) => Identity::Integer(*value),
                MetricAttributeValue::F64(value) => Identity::FloatBits(value.to_bits()),
            };
            (*name, value)
        })
    }
}

impl PartialEq for SeriesKey {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.identity().eq(other.identity())
    }
}

impl Eq for SeriesKey {}

impl Hash for SeriesKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.identity().for_each(|attribute| attribute.hash(state));
    }
}

struct Series {
    metric: &'static LevelMetric,
    key: Arc<SeriesKey>,
    /// The sum of what the guards hold.
    amount: AtomicU64,
    /// How many guards there are.
    holders: AtomicUsize,
}

impl Series {
    fn add_holder(&self, amount: u64) {
        self.holders.fetch_add(1, Ordering::Relaxed);
        self.change(0, amount);
    }

    /// Replaces a part of the sum. The sum of all parts wraps on the way only.
    fn change(&self, before: u64, now: u64) {
        self.amount
            .fetch_add(now.wrapping_sub(before), Ordering::Relaxed);
    }
}

/// The present value of one time series.
#[derive(Clone, Debug, PartialEq)]
pub struct LevelReading {
    pub metric: &'static LevelMetric,
    pub attributes: Vec<(&'static str, MetricAttributeValue)>,
    pub amount: u64,
}

/// The levels that are reported to one observability block.
#[derive(Default)]
pub struct LevelStore {
    log_config: Arc<ServerConfigurationBlock>,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    series: RwLock<FxHashMap<Arc<SeriesKey>, Arc<Series>>>,
}

impl LevelStore {
    #[must_use]
    pub fn new(
        log_config: Arc<ServerConfigurationBlock>,
        control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    ) -> Self {
        Self {
            log_config,
            control_plane_metadata,
            series: RwLock::default(),
        }
    }

    /// The observability block, which names the target.
    #[must_use]
    pub fn log_config(&self) -> &ServerConfigurationBlock {
        &self.log_config
    }

    #[must_use]
    pub const fn control_plane_metadata(&self) -> Option<&Arc<BTreeMap<String, String>>> {
        self.control_plane_metadata.as_ref()
    }

    #[must_use]
    pub fn readings(&self) -> Vec<LevelReading> {
        self.series
            .read()
            .values()
            .map(|series| LevelReading {
                metric: series.metric,
                attributes: series.key.attributes.clone(),
                amount: series.amount.load(Ordering::Relaxed),
            })
            .collect()
    }

    fn hold(
        self: &Arc<Self>,
        metric: &'static LevelMetric,
        key: &Arc<SeriesKey>,
        amount: u64,
    ) -> HeldSeries {
        // A series is removed only with the write lock.
        let known = self
            .series
            .read()
            .get::<SeriesKey>(key.borrow())
            .map(|series| {
                series.add_holder(amount);
                Arc::clone(series)
            });
        let series = known.unwrap_or_else(|| {
            let mut all = self.series.write();
            let series = all.entry(Arc::clone(key)).or_insert_with(|| {
                Arc::new(Series {
                    metric,
                    key: Arc::clone(key),
                    amount: AtomicU64::new(0),
                    holders: AtomicUsize::new(0),
                })
            });
            series.add_holder(amount);
            let series = Arc::clone(series);
            drop(all);
            series
        });
        HeldSeries {
            store: Arc::clone(self),
            series,
        }
    }

    fn remove_unheld(&self, key: &SeriesKey) {
        let mut all = self.series.write();
        if all
            .get(key)
            .is_some_and(|series| series.holders.load(Ordering::Relaxed) == 0)
        {
            all.remove(key);
        }
    }
}

struct HeldSeries {
    store: Arc<LevelStore>,
    series: Arc<Series>,
}

/// Holds a part of a level until it is dropped.
#[must_use = "the level has this part only until the guard is dropped"]
pub struct LevelGuard {
    held: Vec<HeldSeries>,
    amount: u64,
    end: LevelEnd,
}

impl LevelGuard {
    /// Holds `amount` of the level in each of `stores`.
    pub(crate) fn new<'store>(
        stores: impl Iterator<Item = &'store Arc<LevelStore>>,
        metric: &'static LevelMetric,
        attributes: Vec<(&'static str, MetricAttributeValue)>,
        amount: u64,
        end: LevelEnd,
    ) -> Self {
        let mut stores = stores.peekable();
        let held = if stores.peek().is_some() {
            let key = Arc::new(SeriesKey {
                name: metric.name,
                attributes,
            });
            stores
                .map(|store| store.hold(metric, &key, amount))
                .collect()
        } else {
            Vec::new()
        };
        Self { held, amount, end }
    }

    /// Replaces the part that this guard holds.
    pub fn set(&mut self, amount: u64) {
        for HeldSeries { series, .. } in &self.held {
            series.change(self.amount, amount);
        }
        self.amount = amount;
    }
}

impl Drop for LevelGuard {
    fn drop(&mut self) {
        for HeldSeries { store, series } in &self.held {
            series.change(self.amount, 0);
            let is_last = series.holders.fetch_sub(1, Ordering::Relaxed) == 1;
            match self.end {
                LevelEnd::Gone if is_last => store.remove_unheld(&series.key),
                LevelEnd::Gone | LevelEnd::Zero => {}
            }
        }
    }
}

/// Identifies an observability block by its address, and that of its metadata.
type BlockAddress = (usize, usize);

fn remove_unused(stores: &mut FxHashMap<BlockAddress, Arc<LevelStore>>) {
    stores.retain(|_, store| {
        Arc::strong_count(store) > 1 || Arc::strong_count(&store.log_config) > 1
    });
}

/// The levels of all blocks of one backend, also of a replaced configuration
/// while something of it still counts.
#[derive(Clone, Default)]
pub struct LevelStores(Arc<Mutex<FxHashMap<BlockAddress, Arc<LevelStore>>>>);

impl fmt::Debug for LevelStores {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LevelStores").finish_non_exhaustive()
    }
}

impl LevelStores {
    /// The store of a block. Every sink for the block shares it.
    #[must_use]
    pub fn of_block(
        &self,
        log_config: &Arc<ServerConfigurationBlock>,
        control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    ) -> Arc<LevelStore> {
        let address = (
            Arc::as_ptr(log_config).addr(),
            control_plane_metadata.map_or(0, |metadata| Arc::as_ptr(metadata).addr()),
        );
        let mut stores = self.0.lock();
        if let Some(store) = stores.get(&address) {
            return Arc::clone(store);
        }
        // A backend can be without exports, which would remove them.
        remove_unused(&mut stores);
        let store = Arc::new(LevelStore::new(
            Arc::clone(log_config),
            control_plane_metadata.cloned(),
        ));
        // The store keeps the block, so no other one gets its address.
        stores.insert(address, Arc::clone(&store));
        drop(stores);
        store
    }

    /// The stores that a configuration or a [`LevelGuard`] still uses.
    #[must_use]
    pub fn in_use(&self) -> Vec<Arc<LevelStore>> {
        let mut stores = self.0.lock();
        remove_unused(&mut stores);
        stores.values().map(Arc::clone).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CompositeEventSink, Event, EventSink};

    static ACTIVE: LevelMetric = LevelMetric {
        name: "active",
        unit: "{request}",
        description: "",
    };

    struct Target(Arc<LevelStore>);

    impl EventSink for Target {
        fn emit(&self, _event: Event) {}

        fn levels(&self) -> Option<&Arc<LevelStore>> {
            Some(&self.0)
        }
    }

    fn sink(stores: &[&Arc<LevelStore>]) -> CompositeEventSink {
        let target = |store: &&Arc<LevelStore>| Arc::new(Target(Arc::clone(store))) as _;
        CompositeEventSink::new(stores.iter().map(target).collect())
    }

    fn hold(sink: &CompositeEventSink, method: &str, amount: u64, end: LevelEnd) -> LevelGuard {
        let attributes = vec![("method", MetricAttributeValue::String(method.to_owned()))];
        sink.hold_level(&ACTIVE, attributes, amount, end)
    }

    fn amounts(store: &LevelStore) -> Vec<u64> {
        let mut amounts: Vec<_> = store.readings().iter().map(|level| level.amount).collect();
        amounts.sort_unstable();
        amounts
    }

    // Requirement: a level is the sum of its parts for each set of attributes and
    // each target. What is gone leaves the metrics, or leaves a 0.
    #[test]
    fn a_level_is_the_sum_of_what_is_held() {
        let [first, second] = [(); 2].map(|()| Arc::new(LevelStore::default()));
        let (both, only_first) = (sink(&[&first, &second]), sink(&[&first]));
        let mut get = hold(&both, "GET", 1, LevelEnd::Gone);
        let other_get = hold(&only_first, "GET", 1, LevelEnd::Gone);
        let post = hold(&both, "POST", 5, LevelEnd::Zero);
        assert_eq!(
            [&first, &second].map(|store| amounts(store)),
            [[2, 5], [1, 5]]
        );
        get.set(4);
        assert_eq!(
            [&first, &second].map(|store| amounts(store)),
            [[5, 5], [4, 5]]
        );
        get.set(0);
        assert_eq!(
            [&first, &second].map(|store| amounts(store)),
            [[1, 5], [0, 5]]
        );
        drop(get);
        assert_eq!(amounts(&first), [1, 5]);
        assert_eq!(amounts(&second), [5]);
        drop((post, other_get));
        assert_eq!([&first, &second].map(|store| amounts(store)), [[0]; 2]);
    }

    // Requirement: parts that change at the same time are all counted.
    #[test]
    fn a_level_is_right_after_concurrent_changes() {
        let store = Arc::new(LevelStore::default());
        let sink = sink(&[&store]);
        let kept = std::thread::scope(|scope| {
            let threads = [(); 4].map(|()| {
                scope.spawn(|| {
                    for _ in 0..2000 {
                        hold(&sink, "GET", 3, LevelEnd::Gone).set(7);
                    }
                    hold(&sink, "GET", 2, LevelEnd::Gone)
                })
            });
            threads.map(|thread| thread.join().unwrap())
        });
        assert_eq!(amounts(&store), [8]);
        drop(kept);
        assert_eq!(store.readings(), []);
    }

    // Requirement: connections of one host share its levels, and those of a
    // replaced configuration go once nothing of it is in progress.
    #[test]
    fn a_store_lasts_as_long_as_its_block_or_its_parts() {
        let stores = LevelStores::default();
        let block = Arc::new(ServerConfigurationBlock::default());
        let store = stores.of_block(&block, None);
        assert!(Arc::ptr_eq(&store, &stores.of_block(&block, None)));
        assert!(!Arc::ptr_eq(
            &store,
            &stores.of_block(&Arc::default(), None)
        ));
        let request = hold(&sink(&[&store]), "GET", 1, LevelEnd::Zero);
        drop(store);
        assert_eq!(stores.in_use().len(), 1);
        drop(block);
        assert_eq!(
            stores.in_use().iter().map(|store| amounts(store)).next(),
            Some(vec![1])
        );
        drop(request);
        let _next = stores.of_block(&Arc::default(), None);
        assert_eq!(stores.0.lock().len(), 1);
        assert_eq!(stores.in_use().len(), 1);
    }
}
