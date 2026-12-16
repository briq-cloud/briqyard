//! How a journal commit is built (ADR 0174). Both paths write the same bytes.

/// `Lean` retires the state in place and serialises it once, for the capacity checks and for
/// the write. `Legacy` is the path of v0.2.27, kept behind `BRIQYARD_JOURNAL_COMMIT=legacy`
/// until a release that carries the lean path has served production hosts (ADR 0174).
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
            Err(std::env::VarError::NotPresent) => Ok(Self::Lean),
            Err(std::env::VarError::NotUnicode(value)) => Err(value.to_string_lossy().into_owned()),
        }
    }

    /// The path of every journal this process opens, from the environment, read once: at
    /// the first call, which a service makes at startup before it opens a journal.
    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<CommitPath> = std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| Self::from_env().unwrap_or_default())
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lean => "lean",
            Self::Legacy => "legacy",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CommitPath;

    #[test]
    fn only_lean_and_legacy_are_known() {
        assert_eq!(CommitPath::parse("lean"), Some(CommitPath::Lean));
        assert_eq!(CommitPath::parse("legacy"), Some(CommitPath::Legacy));
        assert_eq!(CommitPath::parse(" legacy\n"), Some(CommitPath::Legacy));
        for unknown in ["", "off", "LEAN", "lean,coalesce", "1"] {
            assert_eq!(CommitPath::parse(unknown), None, "{unknown:?}");
        }
        assert_eq!(CommitPath::default(), CommitPath::Lean);
        assert_eq!(CommitPath::Lean.as_str(), "lean");
        assert_eq!(CommitPath::Legacy.as_str(), "legacy");
    }
}
