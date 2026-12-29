use crate::config::{Config, Settings};

pub fn write(_cfg: &Config, _s: &Settings) -> Result<bool, String> {
    Ok(false)
}

pub fn activate(_cfg: &Config, _s: &Settings) -> Result<(), String> {
    Ok(())
}
