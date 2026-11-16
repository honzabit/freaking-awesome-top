//! Symbols the interface draws, in two sets the user picks with `[tui] icons` (Settings →
//! Interface), or `FAT_ICONS` for one run:
//!
//! - `text` (the default): words and plain symbols that every terminal font has.
//! - `nerd`: icons from a Nerd Font (single-cell, drawn in the theme's colors). A terminal
//!   can't tell a program which font it uses, so this is a choice, not a guess; the Settings
//!   list shows a sample of each set to check against.
//!
//! No emoji: they are drawn in their own colors, twice as wide, and differently per terminal.
//! Like the theme, the current set is per thread.
use std::cell::Cell;

/// Set names, for the Settings page.
pub const NAMES: &[&str] = &["text", "nerd"];

/// One symbol: its Nerd Font icon, and what text mode shows in its place, either before
/// other words (`text_prefix`, may be empty) or on its own (`text_mark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Glyph {
    pub nerd: &'static str,
    pub text_prefix: &'static str,
    pub text_mark: &'static str,
}

/// A directory fat could not read.
pub const LOCK: Glyph = Glyph { nerd: "\u{f023}", text_prefix: "", text_mark: "locked" };
/// A hint worth acting on.
pub const TIP: Glyph = Glyph { nerd: "\u{f0eb}", text_prefix: "tip: ", text_mark: "tip" };
/// Looking at the past (rewound).
pub const PAST: Glyph = Glyph { nerd: "\u{f1da}", text_prefix: "", text_mark: "◂◂" };
/// Back to live.
pub const LIVE: Glyph = Glyph { nerd: "\u{f04b}", text_prefix: "", text_mark: "▸" };
/// A mount point / volume.
pub const MOUNT: Glyph = Glyph { nerd: "\u{f0a0}", text_prefix: "", text_mark: "mnt" };
/// The process writing the most.
pub const WRITER: Glyph = Glyph { nerd: "\u{f040}", text_prefix: "writing: ", text_mark: "w" };
/// Worth a look.
pub const WARN: Glyph = Glyph { nerd: "\u{f071}", text_prefix: "! ", text_mark: "!" };
/// A newer fat.
pub const UPDATE: Glyph = Glyph { nerd: "\u{f0aa}", text_prefix: "↑ ", text_mark: "↑" };

/// Every glyph (tests, and the sample line in Settings).
pub const ALL: [Glyph; 8] = [LOCK, TIP, PAST, LIVE, MOUNT, WRITER, WARN, UPDATE];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Set {
    #[default]
    Text,
    Nerd,
}

impl Set {
    pub fn by_name(name: &str) -> Option<Set> {
        match name.trim().to_ascii_lowercase().as_str() {
            "text" | "" => Some(Set::Text),
            "nerd" => Some(Set::Nerd),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Set::Text => "text",
            Set::Nerd => "nerd",
        }
    }

    /// The set `[tui] icons` asks for (FAT_ICONS wins), and what was wrong with it.
    pub fn from_cfg(name: &str, env: &dyn Fn(&str) -> Option<String>) -> (Set, Option<String>) {
        let wanted = env("FAT_ICONS").filter(|v| !v.trim().is_empty()).unwrap_or_else(|| name.to_string());
        match Set::by_name(&wanted) {
            Some(s) => (s, None),
            None => (Set::Text, Some(format!("icons \"{}\" is not one of text, nerd", wanted.trim()))),
        }
    }

    /// A line of every glyph in this set, to see whether the terminal draws them.
    pub fn sample(self) -> String {
        ALL.iter().map(|g| if self == Set::Nerd { g.nerd } else { g.text_mark }).collect::<Vec<_>>().join(" ")
    }
}

thread_local! {
    static CURRENT: Cell<Set> = const { Cell::new(Set::Text) };
}

pub fn set(s: Set) {
    CURRENT.with(|c| c.set(s));
}

pub fn get() -> Set {
    CURRENT.with(|c| c.get())
}

/// `g` before other words: "<icon> " with Nerd Font icons, its text prefix (often nothing) otherwise.
pub fn prefix(g: Glyph) -> String {
    match get() {
        Set::Nerd => format!("{} ", g.nerd),
        Set::Text => g.text_prefix.to_string(),
    }
}

/// `g` standing on its own (a marker in a row or a tab).
pub fn mark(g: Glyph) -> &'static str {
    match get() {
        Set::Nerd => g.nerd,
        Set::Text => g.text_mark,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_parse_and_env_wins() {
        let none = |_: &str| None;
        assert_eq!(Set::from_cfg("", &none), (Set::Text, None));
        assert_eq!(Set::from_cfg("nerd", &none), (Set::Nerd, None));
        let env = |k: &str| (k == "FAT_ICONS").then(|| "text".to_string());
        assert_eq!(Set::from_cfg("nerd", &env).0, Set::Text);
        let (s, p) = Set::from_cfg("emoji", &none);
        assert_eq!(s, Set::Text);
        assert!(p.unwrap().contains("emoji"));
    }

    #[test]
    fn glyphs_are_single_cell_and_never_emoji() {
        for g in ALL {
            assert_eq!(g.nerd.chars().count(), 1);
            assert_eq!(ratatui::text::Span::raw(g.nerd).width(), 1, "{g:?}");
            // Nerd Font icons live in the private use area.
            assert!(('\u{e000}'..='\u{f8ff}').contains(&g.nerd.chars().next().unwrap()), "{g:?}");
            for t in [g.text_prefix, g.text_mark] {
                assert!(!t.chars().any(super::super::screenshots::is_emoji), "{t:?}");
            }
        }
    }

    #[test]
    fn prefix_and_mark_follow_the_set() {
        set(Set::Text);
        assert_eq!((prefix(TIP), mark(LOCK), prefix(LOCK)), ("tip: ".to_string(), "locked", String::new()));
        set(Set::Nerd);
        assert_eq!((prefix(TIP), mark(LOCK)), ("\u{f0eb} ".to_string(), "\u{f023}"));
        set(Set::Text);
    }
}
