//! An HTTP/1.1 forward-proxy engine with injected policy, resolution, screening, audit and credential seams.

#![forbid(unsafe_code)]

mod credential;

pub use credential::Credential;
