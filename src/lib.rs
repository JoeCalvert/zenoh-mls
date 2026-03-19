use openmls::prelude::Ciphersuite;

mod config;
mod error;
mod group;
mod group_manager;
mod group_worker;
mod identity;
mod publisher;
mod session;
mod subscriber;

// TODO: Make the ciphersuite configurable
const DEFAULT_CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

pub use error::{MlsError, Result, ZenohError, ZenohMlsError};
