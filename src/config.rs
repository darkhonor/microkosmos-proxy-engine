//! Engine bounds and upstream-proxy configuration; nothing here has a default.

use std::fmt;
use std::time::Duration;

use crate::Credential;

/// Every time and size limit the engine enforces; the host supplies all of them, each duration nonzero and at most
/// 100 years, and each size within the maximum its field names. Choosing a size the host can afford is the host's.
#[derive(Clone, Debug)]
pub struct Bounds {
    /// Time allowed to read a request head.
    pub head_read: Duration,
    /// Largest request or response head in bytes (at least 8192, at most `isize::MAX`).
    pub head_max_bytes: usize,
    /// hyper's header-count limit for the server and client legs (at most 6,400).
    pub head_max_count: usize,
    /// Time allowed for a policy decision.
    pub decide: Duration,
    /// Challenge responses allowed per connection; zero allows no retry.
    pub challenges: u32,
    /// Time allowed for name resolution.
    pub resolve: Duration,
    /// Time allowed for the whole connect stage.
    pub connect: Duration,
    /// Time allowed for the chained-proxy handshake.
    pub chain: Duration,
    /// Time allowed to read an upstream response head.
    pub upstream_head: Duration,
    /// Idle time after which a relay closes.
    pub idle: Duration,
    /// Time a single direction may make no progress.
    pub stall: Duration,
    /// Longest lifetime of one relay.
    pub lifetime: Duration,
    /// Time allowed for in-flight work at shutdown.
    pub drain: Duration,
    /// Relay copy buffer size in bytes (at most `isize::MAX`).
    pub copy_buffer: usize,
    /// Time a refused connection may linger before closing.
    pub linger: Duration,
    /// Most refused connections lingering at once.
    pub lingering: usize,
}

/// An upstream proxy a route may chain through.
#[derive(Clone, Debug)]
pub struct UpstreamProxy {
    /// Upstream host name or address.
    pub host: String,
    /// Upstream port.
    pub port: u16,
    /// Optional Basic credentials as user and password.
    pub basic: Option<(String, Credential)>,
}

/// Validated engine configuration.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    bounds: Bounds,
    upstreams: Vec<UpstreamProxy>,
    refused_methods: Vec<http::Method>,
}

/// Why an [`EngineConfig`] was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The named bound was zero.
    Zero {
        /// The bound's field name.
        field: &'static str,
    },
    /// `head_max_bytes` was below the minimum.
    HeadMaxTooSmall {
        /// The smallest accepted value.
        min: usize,
        /// The value supplied.
        got: usize,
    },
    /// The named duration exceeded 100 years, past which deadline arithmetic can overflow.
    TooLarge {
        /// The bound's field name.
        field: &'static str,
    },
    /// The named bound was above its maximum.
    TooMany {
        /// The bound's field name.
        field: &'static str,
        /// The largest accepted value.
        max: usize,
        /// The value supplied.
        got: usize,
    },
    /// The `Hop` attribution header is a framing, hop-by-hop or engine-set name.
    ReservedAttribution {
        /// The refused header name.
        name: http::HeaderName,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Zero { field } => write!(f, "bound {field} must not be zero"),
            ConfigError::HeadMaxTooSmall { min, got } => {
                write!(f, "head_max_bytes {got} is below the minimum {min}")
            }
            ConfigError::TooLarge { field } => write!(f, "bound {field} exceeds 100 years"),
            ConfigError::TooMany { field, max, got } => {
                write!(f, "bound {field} {got} is above the maximum {max}")
            }
            ConfigError::ReservedAttribution { name } => {
                write!(f, "attribution header {name} is reserved")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

const HEAD_MAX_MIN: usize = 8192;
// Rests on http 1.x's HeaderMap growth limit of 6,554 distinct entries, with margin for the forward path's six inserts.
const HEAD_COUNT_MAX: usize = 6_400;
const SIZE_MAX: usize = isize::MAX as usize;
const DURATION_MAX: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

impl EngineConfig {
    /// Validates `bounds` and builds the configuration.
    pub fn new(
        bounds: Bounds,
        upstreams: Vec<UpstreamProxy>,
        refused_methods: Vec<http::Method>,
    ) -> Result<EngineConfig, ConfigError> {
        let durations = [
            ("head_read", bounds.head_read),
            ("decide", bounds.decide),
            ("resolve", bounds.resolve),
            ("connect", bounds.connect),
            ("chain", bounds.chain),
            ("upstream_head", bounds.upstream_head),
            ("idle", bounds.idle),
            ("stall", bounds.stall),
            ("lifetime", bounds.lifetime),
            ("drain", bounds.drain),
            ("linger", bounds.linger),
        ];
        let sizes = [
            ("head_max_bytes", bounds.head_max_bytes),
            ("head_max_count", bounds.head_max_count),
            ("copy_buffer", bounds.copy_buffer),
            ("lingering", bounds.lingering),
        ];
        for (field, d) in durations {
            if d.is_zero() {
                return Err(ConfigError::Zero { field });
            }
            if d > DURATION_MAX {
                return Err(ConfigError::TooLarge { field });
            }
        }
        for (field, n) in sizes {
            if n == 0 {
                return Err(ConfigError::Zero { field });
            }
        }
        let maxima = [
            ("head_max_bytes", bounds.head_max_bytes, SIZE_MAX),
            ("head_max_count", bounds.head_max_count, HEAD_COUNT_MAX),
            ("copy_buffer", bounds.copy_buffer, SIZE_MAX),
        ];
        for (field, got, max) in maxima {
            if got > max {
                return Err(ConfigError::TooMany { field, max, got });
            }
        }
        if bounds.head_max_bytes < HEAD_MAX_MIN {
            return Err(ConfigError::HeadMaxTooSmall {
                min: HEAD_MAX_MIN,
                got: bounds.head_max_bytes,
            });
        }
        Ok(EngineConfig {
            bounds,
            upstreams,
            refused_methods,
        })
    }

    /// The validated bounds.
    pub fn bounds(&self) -> &Bounds {
        &self.bounds
    }

    /// The configured upstream proxies.
    pub fn upstreams(&self) -> &[UpstreamProxy] {
        &self.upstreams
    }

    /// Methods refused before policy is consulted.
    pub fn refused_methods(&self) -> &[http::Method] {
        &self.refused_methods
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Zeroer = Box<dyn Fn(&mut Bounds)>;

    fn bounds() -> Bounds {
        let s = Duration::from_secs(1);
        Bounds {
            head_read: s,
            head_max_bytes: 8192,
            head_max_count: 64,
            decide: s,
            challenges: 1,
            resolve: s,
            connect: s,
            chain: s,
            upstream_head: s,
            idle: s,
            stall: s,
            lifetime: s,
            drain: s,
            copy_buffer: 16384,
            linger: s,
            lingering: 8,
        }
    }

    fn build(b: Bounds) -> Result<EngineConfig, ConfigError> {
        EngineConfig::new(b, Vec::new(), Vec::new())
    }

    #[test]
    fn each_zero_bound_is_refused_by_name() {
        let z = Duration::ZERO;
        let rows: Vec<(&'static str, Zeroer)> = vec![
            ("head_read", Box::new(move |b| b.head_read = z)),
            ("head_max_bytes", Box::new(|b| b.head_max_bytes = 0)),
            ("head_max_count", Box::new(|b| b.head_max_count = 0)),
            ("decide", Box::new(move |b| b.decide = z)),
            ("resolve", Box::new(move |b| b.resolve = z)),
            ("connect", Box::new(move |b| b.connect = z)),
            ("chain", Box::new(move |b| b.chain = z)),
            ("upstream_head", Box::new(move |b| b.upstream_head = z)),
            ("idle", Box::new(move |b| b.idle = z)),
            ("stall", Box::new(move |b| b.stall = z)),
            ("lifetime", Box::new(move |b| b.lifetime = z)),
            ("drain", Box::new(move |b| b.drain = z)),
            ("copy_buffer", Box::new(|b| b.copy_buffer = 0)),
            ("linger", Box::new(move |b| b.linger = z)),
            ("lingering", Box::new(|b| b.lingering = 0)),
        ];
        assert_eq!(rows.len(), 15);
        for (field, zero) in rows {
            let mut b = bounds();
            zero(&mut b);
            assert_eq!(
                build(b).unwrap_err(),
                ConfigError::Zero { field },
                "{field}"
            );
        }
    }

    #[test]
    fn each_duration_above_a_century_is_refused_by_name() {
        let century = Duration::from_secs(100 * 365 * 24 * 60 * 60);
        let fields = [
            "head_read",
            "decide",
            "resolve",
            "connect",
            "chain",
            "upstream_head",
            "idle",
            "stall",
            "lifetime",
            "drain",
            "linger",
        ];
        for field in fields {
            for (d, refused) in [
                (Duration::MAX, true),
                (century + Duration::from_nanos(1), true),
                (century, false),
            ] {
                let mut b = bounds();
                *duration(&mut b, field) = d;
                let built = build(b);
                if refused {
                    assert_eq!(
                        built.unwrap_err(),
                        ConfigError::TooLarge { field },
                        "{field}"
                    );
                } else {
                    assert!(built.is_ok(), "{field}");
                }
            }
        }
    }

    fn duration<'a>(b: &'a mut Bounds, field: &str) -> &'a mut Duration {
        match field {
            "head_read" => &mut b.head_read,
            "decide" => &mut b.decide,
            "resolve" => &mut b.resolve,
            "connect" => &mut b.connect,
            "chain" => &mut b.chain,
            "upstream_head" => &mut b.upstream_head,
            "idle" => &mut b.idle,
            "stall" => &mut b.stall,
            "lifetime" => &mut b.lifetime,
            "drain" => &mut b.drain,
            "linger" => &mut b.linger,
            _ => unreachable!(),
        }
    }

    #[test]
    fn head_max_count_above_6400_is_refused() {
        let mut b = bounds();
        b.head_max_count = 6_400;
        assert!(build(b).is_ok());
        let mut b = bounds();
        b.head_max_count = 6_401;
        assert_eq!(
            build(b).unwrap_err(),
            ConfigError::TooMany {
                field: "head_max_count",
                max: 6_400,
                got: 6_401
            }
        );
    }

    #[test]
    fn sizes_above_isize_max_are_refused() {
        let max = isize::MAX as usize;
        for field in ["head_max_bytes", "copy_buffer"] {
            for (n, refused) in [(usize::MAX, true), (max + 1, true), (max, false)] {
                let mut b = bounds();
                match field {
                    "head_max_bytes" => b.head_max_bytes = n,
                    _ => b.copy_buffer = n,
                }
                let built = build(b);
                if refused {
                    assert_eq!(
                        built.unwrap_err(),
                        ConfigError::TooMany { field, max, got: n },
                        "{field}"
                    );
                } else {
                    assert!(built.is_ok(), "{field}");
                }
            }
        }
    }

    #[test]
    fn challenges_zero_builds() {
        let mut b = bounds();
        b.challenges = 0;
        assert_eq!(build(b).unwrap().bounds().challenges, 0);
    }

    #[test]
    fn head_max_below_8192_is_refused() {
        let mut b = bounds();
        b.head_max_bytes = 8191;
        assert_eq!(
            build(b).unwrap_err(),
            ConfigError::HeadMaxTooSmall {
                min: 8192,
                got: 8191
            }
        );
        assert!(build(bounds()).is_ok());
    }

    #[test]
    fn getters_return_what_was_built() {
        let up = UpstreamProxy {
            host: "up".into(),
            port: 3128,
            basic: None,
        };
        let c = EngineConfig::new(bounds(), vec![up], vec![http::Method::TRACE]).unwrap();
        assert_eq!(c.upstreams().len(), 1);
        assert_eq!(c.upstreams()[0].port, 3128);
        assert_eq!(c.refused_methods(), &[http::Method::TRACE]);
    }

    #[test]
    fn errors_display() {
        assert_eq!(
            ConfigError::Zero { field: "idle" }.to_string(),
            "bound idle must not be zero"
        );
        assert_eq!(
            ConfigError::HeadMaxTooSmall { min: 8192, got: 1 }.to_string(),
            "head_max_bytes 1 is below the minimum 8192"
        );
        assert_eq!(
            ConfigError::TooLarge { field: "idle" }.to_string(),
            "bound idle exceeds 100 years"
        );
        assert_eq!(
            ConfigError::TooMany {
                field: "head_max_count",
                max: 6548,
                got: 6549
            }
            .to_string(),
            "bound head_max_count 6549 is above the maximum 6548"
        );
        assert_eq!(
            ConfigError::ReservedAttribution {
                name: http::header::HOST
            }
            .to_string(),
            "attribution header host is reserved"
        );
    }
}
