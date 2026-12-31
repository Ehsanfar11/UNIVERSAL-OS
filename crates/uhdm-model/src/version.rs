//! Strict kernel/driver version and constraint expressions.

use std::fmt;

use crate::error::ModelError;

/// Numeric `major.minor.patch` version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    /// Parse a strict three-part numeric version. No `v` prefix, no suffixes.
    pub fn parse(value: &str) -> Result<Self, ModelError> {
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() != 3 {
            return Err(ModelError::new(
                "version",
                format!("expected major.minor.patch, got '{value}'"),
            ));
        }
        let mut nums = [0u32; 3];
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ModelError::new(
                    "version",
                    format!("expected digits in '{value}'"),
                ));
            }
            nums[i] = part.parse::<u32>().map_err(|_| {
                ModelError::new("version", format!("number out of range in '{value}'"))
            })?;
        }
        Ok(Self {
            major: nums[0],
            minor: nums[1],
            patch: nums[2],
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Ge,
    Le,
    Gt,
    Lt,
    Eq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Comparator {
    op: Op,
    version: Version,
}

/// A constraint expression: comparators joined by commas, all must hold.
///
/// Example: `">= 6.0.0, < 7.0.0"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    comparators: Vec<Comparator>,
}

impl Constraint {
    pub fn parse(expr: &str) -> Result<Self, ModelError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(ModelError::new("constraint", "constraint must not be empty"));
        }
        let mut comparators = Vec::new();
        for part in trimmed.split(',') {
            let part = part.trim();
            let (op, rest) = if let Some(r) = part.strip_prefix(">=") {
                (Op::Ge, r)
            } else if let Some(r) = part.strip_prefix("<=") {
                (Op::Le, r)
            } else if let Some(r) = part.strip_prefix('>') {
                (Op::Gt, r)
            } else if let Some(r) = part.strip_prefix('<') {
                (Op::Lt, r)
            } else if let Some(r) = part.strip_prefix('=') {
                (Op::Eq, r)
            } else {
                return Err(ModelError::new(
                    "constraint",
                    format!("missing operator in '{part}'"),
                ));
            };
            let rest = rest.trim_start();
            let version = Version::parse(rest).map_err(|e| {
                ModelError::new("constraint", format!("invalid version in '{part}': {}", e.message))
            })?;
            comparators.push(Comparator { op, version });
        }
        Ok(Self { comparators })
    }

    pub fn accepts(&self, version: &Version) -> bool {
        self.comparators.iter().all(|c| match c.op {
            Op::Ge => *version >= c.version,
            Op::Le => *version <= c.version,
            Op::Gt => *version > c.version,
            Op::Lt => *version < c.version,
            Op::Eq => *version == c.version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn parses_versions() {
        assert_eq!(v("6.5.0"), Version { major: 6, minor: 5, patch: 0 });
        assert_eq!(v("0.0.0"), Version { major: 0, minor: 0, patch: 0 });
    }

    #[test]
    fn rejects_bad_versions() {
        for bad in ["", "6", "6.5", "6.5.0.1", "v6.5.0", "6.5.x", "6.5.0-rc1", " 6.5.0"] {
            assert!(Version::parse(bad).is_err(), "should reject '{bad}'");
        }
    }

    #[test]
    fn compares_numerically_not_textually() {
        assert!(v("6.10.0") > v("6.9.0"));
        assert!(v("6.0.10") > v("6.0.9"));
    }

    #[test]
    fn range_constraint() {
        let c = Constraint::parse(">= 6.0.0, < 7.0.0").unwrap();
        assert!(c.accepts(&v("6.0.0")));
        assert!(c.accepts(&v("6.10.0")));
        assert!(!c.accepts(&v("7.0.0")));
        assert!(!c.accepts(&v("5.15.0")));
    }

    #[test]
    fn operators() {
        assert!(Constraint::parse("= 6.1.0").unwrap().accepts(&v("6.1.0")));
        assert!(!Constraint::parse("= 6.1.0").unwrap().accepts(&v("6.1.1")));
        assert!(Constraint::parse("> 6.1.0").unwrap().accepts(&v("6.1.1")));
        assert!(!Constraint::parse("> 6.1.0").unwrap().accepts(&v("6.1.0")));
        assert!(Constraint::parse("< 6.1.0").unwrap().accepts(&v("6.0.9")));
        assert!(Constraint::parse("<= 6.1.0").unwrap().accepts(&v("6.1.0")));
    }

    #[test]
    fn rejects_bad_constraints() {
        for bad in ["", "   ", "6.0.0", "~> 1.0.0", ">= 6", ">= 6.0.0,", ", >= 6.0.0", ">= 6.0.0, <="] {
            assert!(Constraint::parse(bad).is_err(), "should reject '{bad}'");
        }
    }
}
