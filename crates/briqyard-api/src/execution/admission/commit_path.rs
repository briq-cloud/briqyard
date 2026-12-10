//! How a journal commit is built (ADR 0174). Both paths write the same bytes.

/// `Lean` retires the state in place and serialises it once, for the capacity checks and for
/// the write. `Legacy` is the path of v0.2.27, kept for one release behind
/// `BRIQYARD_JOURNAL_COMMIT=legacy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CommitPath {
    #[default]
    Lean,
    Legacy,
}

impl CommitPath {
    /// `None` for a value that is not `lean` or `legacy`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "lean" => Some(Self::Lean),
            "legacy" => Some(Self::Legacy),
            _ => None,
        }
    }

    /// `BRIQYARD_JOURNAL_COMMIT`: `lean` when unset, and the value itself as the error when
    /// it is not one the switch knows, so a service can warn before it takes the default.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("BRIQYARD_JOURNAL_COMMIT") {
            Ok(value) => Self::parse(&value).ok_or(value),
            Err(_) => Ok(Self::Lean),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lean => "lean",
            Self::Legacy => "legacy",
        }
    }
}
