//! `mortis-fetch`: async concurrent prefetch engine for distfiles and
//! binpkgs described by a [`mortis_plan::FetchManifest`].
//!
//! Seams: [`Transport`] (HTTP provider [`http::HttpTransport`], mocks in
//! tests), [`EventSink`] (progress rendering), and
//! `mortis_store::signature::SignatureVerifier` (gpkg signatures), the
//! latter two supplied as optional coeffects through
//! [`mortis_kernel::Capabilities`]. Effects: one [`effect::FetchEffect`] per
//! destination path, planned through the kernel `EffectPlan`.

mod auth;
pub mod binhost;
mod chunking;
mod download;
pub mod effect;
mod engine;
mod events;
pub mod http;
mod land;
mod limiter;
mod mirrors;
mod proxy;
mod ro_distdirs;
mod tls;
pub mod transport;

pub use binhost::{
    BinhostRefreshOptions, BinhostRefreshOutcome, BinhostRefreshReport, refresh_binhost_indexes,
};
pub use download::MAX_UNBOUNDED_DOWNLOAD_BYTES;
pub use effect::FetchPlanError;
pub use engine::{Engine, EngineOptions};
pub use events::{Event, EventSink};
pub use proxy::ProxyConfig;
pub use transport::{Body, ByteRange, ContentRange, Request, Response, Transport, TransportError};
