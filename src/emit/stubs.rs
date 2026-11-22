//! No-op emitter for --dry-run: renders through the chosen format-pack but
//! never touches the network. Delivery always succeeds; the engine prints the
//! preview itself.

use super::Emitter;
use crate::render::Rendered;
use anyhow::Result;

pub struct NullEmitter;

impl Emitter for NullEmitter {
    fn deliver(&mut self, _r: &Rendered) -> Result<()> {
        Ok(())
    }
    fn test(&self) -> Result<String> {
        Ok("dry-run: no target".into())
    }
}
