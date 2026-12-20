//! Launch flags for `403.exe`.
//!
//! Live Windows mode talks to `\\.\pipe\403Ipc`. Mock data is opt-in only
//! (`--mock` or `FOUR03_DESKTOP_MOCK=1`) so a missing `403Service` never
//! silently paints fake alerts.

/// Environment variable that opts the desktop into mock IPC.
pub const MOCK_ENV: &str = "FOUR03_DESKTOP_MOCK";

/// Parsed `403.exe` startup options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopLaunchOptions {
    /// Use the in-memory mock instead of the live named pipe.
    pub mock: bool,
    /// Start hidden in the tray (`--tray`, also passed by autostart).
    pub start_in_tray: bool,
}

impl DesktopLaunchOptions {
    /// Read process args and [`MOCK_ENV`].
    pub fn from_env() -> Self {
        Self::parse(std::env::args(), std::env::var(MOCK_ENV).ok().as_deref())
    }

    /// Parse CLI args plus an optional mock-env value.
    pub fn parse<I, S>(args: I, mock_env: Option<&str>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut mock = mock_env_enabled(mock_env);
        let mut start_in_tray = false;
        for arg in args {
            match arg.as_ref() {
                "--mock" => mock = true,
                "--tray" => start_in_tray = true,
                _ => {}
            }
        }
        Self {
            mock,
            start_in_tray,
        }
    }
}

fn mock_env_enabled(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_mode_is_the_default() {
        let options = DesktopLaunchOptions::parse(["403.exe"], None);
        assert!(!options.mock);
        assert!(!options.start_in_tray);
    }

    #[test]
    fn mock_flag_and_env_are_explicit_opt_in() {
        assert!(DesktopLaunchOptions::parse(["403.exe", "--mock"], None).mock);
        assert!(DesktopLaunchOptions::parse(["403.exe"], Some("1")).mock);
        assert!(!DesktopLaunchOptions::parse(["403.exe"], Some("0")).mock);
        assert!(!DesktopLaunchOptions::parse(["403.exe"], Some("true")).mock);
        assert!(!DesktopLaunchOptions::parse(["403.exe"], Some("")).mock);
    }

    #[test]
    fn tray_flag_starts_minimized_without_enabling_mock() {
        let options = DesktopLaunchOptions::parse(["403.exe", "--tray"], None);
        assert!(options.start_in_tray);
        assert!(!options.mock);
        let both = DesktopLaunchOptions::parse(["403.exe", "--tray", "--mock"], None);
        assert!(both.start_in_tray);
        assert!(both.mock);
    }
}
