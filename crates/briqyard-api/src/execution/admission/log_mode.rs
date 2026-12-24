//! Whether the services of a host write the journal log (ADR 0175, ADR 0193).

/// The switch of one process: `Off` writes the whole of `journal.json` at every commit, and
/// folds a log it finds; `On` appends a frame to `journal.log`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogMode {
    #[default]
    Off,
    On,
}

impl LogMode {
    /// `None` for a value that is not `on` or `off`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// `BRIQYARD_JOURNAL_LOG`: `off` when unset, and the value itself as the error when it is
    /// not one the switch knows, so a service can warn before it takes the default.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("BRIQYARD_JOURNAL_LOG") {
            Ok(value) => Self::parse(&value).ok_or(value),
            Err(std::env::VarError::NotPresent) => Ok(Self::Off),
            Err(std::env::VarError::NotUnicode(value)) => Err(value.to_string_lossy().into_owned()),
        }
    }

    /// The mode of every journal this process opens, read once: at the first call, which a
    /// service makes at startup before it opens a journal.
    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<LogMode> = std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| Self::from_env().unwrap_or_default())
    }

    pub fn writes(self) -> bool {
        self == Self::On
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LogMode;

    #[test]
    fn only_on_and_off_are_known_and_off_is_the_default() {
        assert_eq!(LogMode::parse("on"), Some(LogMode::On));
        assert_eq!(LogMode::parse(" off\n"), Some(LogMode::Off));
        for unknown in ["", "ON", "1", "true", "lean"] {
            assert_eq!(LogMode::parse(unknown), None, "{unknown:?}");
        }
        assert_eq!(LogMode::default(), LogMode::Off);
        assert!(!LogMode::Off.writes() && LogMode::On.writes());
    }
}
