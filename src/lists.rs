//! Lists of addresses and domains downloaded from the web, for URL aliases and DNS blocklists.
use crate::config::Net;

/// Addresses of a list that was downloaded before. Empty if it never was.
pub fn nets(_url: &str) -> Vec<Net> {
    vec![]
}

/// Names of a list that was downloaded before. Empty if it never was.
pub fn domains(_url: &str) -> Vec<crate::config::Host> {
    vec![]
}
