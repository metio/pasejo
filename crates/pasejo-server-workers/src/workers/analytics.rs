// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Metrics written to Workers Analytics Engine.

use pasejo_protocol::Id;
use pasejo_server_core::analytics::{Metric, Recorder};
use worker::{AnalyticsEngineDataPointBuilder, AnalyticsEngineDataset, Env, console_error};

/// The Analytics Engine dataset binding.
pub const BINDING: &str = "ANALYTICS";

/// Writes metrics to the dataset bound as [`BINDING`], or drops them when
/// the deployment binds none.
pub struct Analytics(Option<AnalyticsEngineDataset>);

impl Analytics {
    pub fn from_env(env: &Env) -> Self {
        Self(env.analytics_engine(BINDING).ok())
    }
}

impl Recorder for Analytics {
    fn record(&self, org: Option<Id>, metric: Metric) {
        let Some(dataset) = &self.0 else {
            return;
        };
        let point = metric.data_point(org);
        let index = point.index.map(|org| org.to_string());
        let mut builder = AnalyticsEngineDataPointBuilder::new()
            .blobs(point.blobs)
            .doubles(point.doubles);
        if let Some(index) = &index {
            builder = builder.indexes([index.as_str()]);
        }
        if let Err(error) = builder.write_to(dataset) {
            console_error!("analytics: {error}");
        }
    }
}
