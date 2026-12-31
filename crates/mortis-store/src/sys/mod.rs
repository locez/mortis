//! Zero-Portage-dependency OS, filesystem, process-group, and environment
//! safety primitives shared across the workspace.

pub mod env_scrub;
pub mod pgrp;
pub mod redact;
pub mod root_path;
pub mod safe_fs;
