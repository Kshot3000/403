//! The AI guard: freezes a suspicious program, lets an AI that the person chose
//! look into it, and acts on the answer within fixed limits.
//!
//! The AI runs in the desktop app with the person's rights. This service never
//! uses the network and never talks to a model. See [`cases`] for the limits.

mod cases;
mod evidence;
mod journal;
mod rules;
mod store;
#[cfg(test)]
mod tests;

pub use cases::Guard;
pub(crate) use cases::{
    after_event, after_file_alert, claim, decide, evidence, fail, forget_rule, get, may_hold,
    person_undid, recover, set_settings, status, submit, tick,
};
