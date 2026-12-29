//! Stub: the lists branch has the real one, with the same signatures.
use crate::engine::Engine;
use std::sync::{Arc, mpsc::{Receiver, channel}};

/// Called every 15 seconds.
pub fn tick(_e: &Arc<Engine>) {}

pub fn busy() -> bool {
    false
}

pub fn start(_e: &Arc<Engine>, _who: &str, _what: String, _time: u64) -> Receiver<()> {
    channel().1
}
