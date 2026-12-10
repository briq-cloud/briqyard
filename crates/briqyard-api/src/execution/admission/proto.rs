//! Measurement switch for the journal's commit path (`BRIQYARD_JOURNAL_PROTO`). Off is
//! the production path; nothing here changes what a journal file contains.

/// `lean`: one serialisation and no copy of the state per commit. `coalesce`: a caller that
/// brackets back-to-back commits with `defer_commits` and `flush_deferred` writes them once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalProto {
    pub lean: bool,
    pub coalesce: bool,
}

impl JournalProto {
    pub const OFF: Self = Self {
        lean: false,
        coalesce: false,
    };
    pub const LEAN: Self = Self {
        lean: true,
        coalesce: false,
    };
    pub const LEAN_COALESCE: Self = Self {
        lean: true,
        coalesce: true,
    };

    /// `BRIQYARD_JOURNAL_PROTO`: off when unset, and the value itself when it is not one
    /// the switch knows, so a service can warn before it falls back to off.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("BRIQYARD_JOURNAL_PROTO") {
            Ok(value) => Self::parse(&value).ok_or(value),
            Err(_) => Ok(Self::OFF),
        }
    }

    /// `None` for a value that is not `off`, `lean` or `lean,coalesce`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "" | "off" => Some(Self::OFF),
            "lean" => Some(Self::LEAN),
            "lean,coalesce" => Some(Self::LEAN_COALESCE),
            _ => None,
        }
    }
}
