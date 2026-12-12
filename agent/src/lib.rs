//! HBS asset agent.
//!
//! The scanner (`hbs-extractor`) is a one-shot, no-network, single-file tool.
//! Asset management is the opposite shape: a host service that starts at boot,
//! keeps collecting, and shares what it finds with the dashboard 24/7. Mixing
//! the two would destroy the scanner's guarantee, so the agent is its own
//! binary with its own lifecycle.
//!
//! What this build does: collect on a fixed interval (or once with `--once`),
//! write a local snapshot pair (current + previous) under the data directory,
//! and - when an endpoint and token are configured - POST the snapshot to the
//! dashboard with a bearer token. Collection is read-only: the agent's
//! [`env::SystemEnv`] only reads named files and runs a fixed, hard-coded set of
//! query commands. Privileged actions and screen sharing are a later phase and
//! are gated in `docs/asset-management.md`.

pub mod actions;
pub mod collect;
pub mod env;
pub mod identity;
pub mod seal;
pub mod service;
pub mod state;
