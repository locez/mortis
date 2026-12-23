//! mortis-fetch (L2): async concurrent prefetch engine for distfiles and
//! binpkgs described by a [`mortis_plan::FetchManifest`].
//!
//! Owner: `fetch` worker. Signatures are the handoff contract.

pub mod effect;
pub mod engine;
pub mod http;
pub mod transport;

pub use engine::{Engine, EngineOptions};
pub use transport::{Body, Request, Response, Transport, TransportError};
