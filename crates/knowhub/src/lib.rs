//! `knowhub` v1.0.0 composition root: re-exports `knowhub-app` and `knowhub-gateway` and provides the `IsolatedCluster` black-box verification & lock-free SLO benchmark harness.

pub use knowhub_app as app;
pub use knowhub_gateway as gateway;

pub mod bench_harness;
