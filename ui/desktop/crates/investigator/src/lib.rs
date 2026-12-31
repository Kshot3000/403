//! Runs the AI side of the AI guard, with the person's own rights.
//!
//! `403Service` opens a case and collects the evidence. This crate hands that
//! evidence to the model that the person chose, and hands the answer back. It
//! can't act on the PC: the service checks each answer and decides what to do.
//!
//! Hosted models get only the evidence of one case at a time, with the names
//! of the person and the PC, and anything that looks like a password, taken out.

pub mod agent;
pub mod exam;
pub mod http;
pub mod keys;
pub mod pipe;
mod prompt;
pub mod provider;
pub mod redact;
pub mod wire;
pub mod worker;

pub use agent::{investigate, CaseFile, Helper, Model, Rejected, Stopped};
pub use provider::{Choice, Provider};
pub use worker::{Ask, Parts, Service, Worker};
