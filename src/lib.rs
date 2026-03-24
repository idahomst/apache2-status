// Library entry point — exposes internals for integration tests.
// The binary entry point remains src/main.rs.
#![allow(dead_code)]
pub mod analyzer;
pub mod collector;
pub mod config;
pub mod errors;
pub mod formatter;
