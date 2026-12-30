use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use ferric_observability::LevelStores;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::DescriptorEncoder;
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Unit;

use crate::config::listen_address;
use crate::{DynamicLabels, Suffixes, add_metadata, attribute_labels, help_text, name_and_unit};

/// Reads the levels for one endpoint at each scrape.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LevelCollector {
    pub(crate) stores: LevelStores,
    pub(crate) listen: SocketAddr,
}

/// One metric with all its time series.
struct Levels {
    help: String,
    unit: Option<Unit>,
    amounts: BTreeMap<DynamicLabels, u64>,
}

impl LevelCollector {
    /// The levels by metric name. Those of several blocks with the same labels
    /// are one time series.
    fn read(&self) -> BTreeMap<String, Levels> {
        let mut metrics: BTreeMap<String, Levels> = BTreeMap::new();
        for store in self.stores.in_use() {
            // Validation refuses an invalid address, so no block has one.
            if !listen_address(store.log_config()).is_ok_and(|listen| listen == self.listen) {
                continue;
            }
            for reading in store.readings() {
                let metric = reading.metric;
                let (name, unit) = name_and_unit(metric.name, Some(metric.unit), Suffixes::Unit);
                let mut labels = attribute_labels(&reading.attributes);
                add_metadata(&mut labels, store.control_plane_metadata());
                let levels = metrics.entry(name).or_insert_with(|| Levels {
                    help: help_text(Some(metric.description), Some(metric.unit)),
                    unit,
                    amounts: BTreeMap::new(),
                });
                let sum = levels.amounts.entry(labels.into()).or_default();
                *sum = sum.saturating_add(reading.amount);
            }
        }
        metrics
    }
}

impl Collector for LevelCollector {
    fn encode(&self, mut encoder: DescriptorEncoder<'_>) -> Result<(), fmt::Error> {
        for (name, levels) in self.read() {
            let Levels {
                help,
                unit,
                amounts,
            } = levels;
            let mut metric =
                encoder.encode_descriptor(&name, &help, unit.as_ref(), MetricType::Gauge)?;
            for (labels, amount) in amounts {
                metric.encode_family(&labels)?.encode_gauge(&amount)?;
            }
        }
        Ok(())
    }
}
