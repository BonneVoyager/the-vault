//! Password generator state (specs/05-ui.md §2.4): the spec behind the popover's controls,
//! the current preview, and where a "Use" would put it.

use std::ops::RangeInclusive;

use gpui::Context;
use vault_core::{
    FieldKind, PassphraseSpec, PasswordSpec, SecretString, generated_bits,
    generated_passphrase_bits, passphrase, password,
};

use super::{AppState, Mode};

pub const LENGTH_RANGE: RangeInclusive<usize> = 8..=64;
pub const WORDS_RANGE: RangeInclusive<usize> = 3..=8;
/// Separators offered in the passphrase tab.
pub const SEPARATORS: [char; 5] = ['-', '.', '_', ' ', ','];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GenTab {
    #[default]
    Password,
    Passphrase,
}

/// Where the open generator popover is anchored and what "Use" fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorTarget {
    /// ⌘G: anchored in the item list header, no "Use".
    Global,
    /// The "Generate" button of the edit-buffer row with this key.
    Field(u64),
}

/// A password-class toggle in the Password tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharClass {
    Lower,
    Upper,
    Digits,
    Symbols,
    ExcludeAmbiguous,
}

pub struct Generator {
    pub tab: GenTab,
    pub password: PasswordSpec,
    pub passphrase: PassphraseSpec,
    preview: SecretString,
}

impl Default for Generator {
    fn default() -> Self {
        let mut g = Self {
            tab: GenTab::default(),
            password: PasswordSpec::default(),
            passphrase: PassphraseSpec::default(),
            preview: SecretString::new(String::new()),
        };
        g.regenerate();
        g
    }
}

impl Generator {
    pub fn preview(&self) -> &SecretString {
        &self.preview
    }

    /// Bits for the preview's meter (05 §2.4): the exact entropy of the current tab's
    /// settings (`generated_bits` / `generated_passphrase_bits`), not the zxcvbn estimate
    /// used for typed values, since the output is uniformly random by construction.
    pub fn preview_bits(&self) -> f64 {
        match self.tab {
            GenTab::Password => generated_bits(&self.password),
            GenTab::Passphrase => generated_passphrase_bits(&self.passphrase),
        }
    }

    #[cfg(test)]
    fn set_preview_for_tests(&mut self, preview: SecretString) {
        self.preview = preview;
    }

    /// Drops the preview (lock): no generated value outlives the session. The spec stays;
    /// [`AppState::open_generator`] regenerates before the popover shows again.
    pub fn clear_preview(&mut self) {
        self.preview = SecretString::new(String::new());
    }

    pub fn regenerate(&mut self) {
        self.preview = match self.tab {
            GenTab::Password => password(&self.password),
            GenTab::Passphrase => passphrase(&self.passphrase),
        };
    }

    pub fn set_tab(&mut self, tab: GenTab) {
        if self.tab != tab {
            self.tab = tab;
            self.regenerate();
        }
    }

    pub fn set_length(&mut self, length: usize) {
        let length = length.clamp(*LENGTH_RANGE.start(), *LENGTH_RANGE.end());
        if self.password.length != length {
            self.password.length = length;
            self.regenerate();
        }
    }

    /// Flips a class. The last enabled character class cannot be turned off.
    pub fn toggle(&mut self, class: CharClass) {
        let p = &mut self.password;
        let enabled = [p.lower, p.upper, p.digits, p.symbols]
            .iter()
            .filter(|b| **b)
            .count();
        let flag = match class {
            CharClass::Lower => &mut p.lower,
            CharClass::Upper => &mut p.upper,
            CharClass::Digits => &mut p.digits,
            CharClass::Symbols => &mut p.symbols,
            CharClass::ExcludeAmbiguous => &mut p.exclude_ambiguous,
        };
        if *flag && enabled == 1 && class != CharClass::ExcludeAmbiguous {
            return;
        }
        *flag = !*flag;
        self.regenerate();
    }

    pub fn set_words(&mut self, words: usize) {
        let words = words.clamp(*WORDS_RANGE.start(), *WORDS_RANGE.end());
        if self.passphrase.words != words {
            self.passphrase.words = words;
            self.regenerate();
        }
    }

    pub fn set_separator(&mut self, separator: char) {
        self.passphrase.separator = separator;
        self.regenerate();
    }

    pub fn toggle_capitalize(&mut self) {
        self.passphrase.capitalize = !self.passphrase.capitalize;
        self.regenerate();
    }

    pub fn toggle_number(&mut self) {
        self.passphrase.number = !self.passphrase.number;
        self.regenerate();
    }
}

impl AppState {
    /// ⌘G (Global) or a password row's Generate button (Field).
    pub fn open_generator(&mut self, target: GeneratorTarget, cx: &mut Context<Self>) {
        if !self.main_active() {
            return;
        }
        // A field target must be a password row of the current edit buffer.
        if let GeneratorTarget::Field(key) = target {
            let ok = self
                .edit_buffer()
                .and_then(|b| b.field(key))
                .is_some_and(|f| f.kind == FieldKind::Password);
            if !ok {
                return;
            }
        }
        self.generator.regenerate();
        self.generator_target = Some(target);
        cx.notify();
    }

    pub fn close_generator(&mut self, cx: &mut Context<Self>) {
        if self.generator_target.take().is_some() {
            cx.notify();
        }
    }

    /// Mutates the generator spec from the popover's controls.
    pub fn update_generator(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut Generator)) {
        f(&mut self.generator);
        cx.notify();
    }

    /// Copy in the popover: the preview goes through the same auto-clearing copy path.
    pub fn copy_generated(&mut self, cx: &mut Context<Self>) {
        if self.main_active() {
            let value = self.generator.preview().clone();
            self.copy_secret(value, cx);
        }
    }

    /// "Use": writes the preview into the target field and closes the popover.
    pub fn use_generated(&mut self, cx: &mut Context<Self>) {
        let Some(GeneratorTarget::Field(key)) = self.generator_target else {
            return;
        };
        let value = self.generator.preview().clone();
        if let Mode::Edit(b) | Mode::New(_, b) = &mut self.mode {
            b.touch();
            // Capped like typed input (§2.3).
            b.fill_value(key, value);
        }
        self.generator_target = None;
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use gpui::{AppContext as _, TestAppContext};
    use vault_core::{ExposeSecret as _, Field, Item, Uuid};

    use super::*;
    use crate::state::EditBuffer;

    /// "Use" goes through the edit buffer's cap (§2.3): an over-long preview is cut,
    /// flagged and pushed to the input.
    #[gpui::test]
    fn use_generated_is_capped(cx: &mut TestAppContext) {
        let limit = EditBuffer::FIELD_LIMIT_BYTES;
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |st, cx| {
            let mut item = Item::new("t", st.device_id(), 1);
            let blank = SecretString::new(String::new());
            item.fields = vec![Field::new("password", FieldKind::Password, blank, 1)];
            st.mode = Mode::Edit(EditBuffer::new(item));
            let key = st.edit_buffer().unwrap().keys[0];
            st.generator_target = Some(GeneratorTarget::Field(key));
            st.generator
                .set_preview_for_tests(SecretString::new("g".repeat(limit + 3)));
            st.use_generated(cx);

            let b = st.edit_buffer().unwrap();
            assert_eq!(b.field(key).unwrap().value.expose_secret().len(), limit);
            assert!(b.row_limited(key));
            assert_eq!(b.pushed, vec![key]);
            assert!(st.generator_target.is_none());
        });
    }

    /// 05 §2.4: default length 20; the meter reads the settings' exact entropy.
    #[test]
    fn default_is_twenty_and_meter_uses_generated_bits() {
        let mut g = Generator::default();
        assert_eq!(g.password.length, 20);
        assert_eq!(g.preview().expose_secret().chars().count(), 20);
        assert_eq!(g.preview_bits(), generated_bits(&g.password));
        assert!((g.preview_bits() - 20. * 83f64.log2()).abs() < 1e-9);
        assert_eq!(crate::ui::strength_label(g.preview_bits()).0, "Strong");
        g.set_tab(GenTab::Passphrase);
        assert_eq!(g.preview_bits(), generated_passphrase_bits(&g.passphrase));
    }

    #[test]
    fn spec_follows_the_controls() {
        let mut g = Generator::default();
        g.set_length(3);
        assert_eq!(g.password.length, 8, "clamped to the slider range");
        g.set_length(100);
        assert_eq!(g.password.length, 64);
        g.set_length(16);
        g.toggle(CharClass::Symbols);
        g.toggle(CharClass::Upper);
        assert_eq!(
            g.password,
            PasswordSpec {
                length: 16,
                lower: true,
                upper: false,
                digits: true,
                symbols: false,
                exclude_ambiguous: true,
            }
        );
        let preview = g.preview().expose_secret().to_owned();
        assert_eq!(preview.chars().count(), 16);
        assert!(
            preview
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );

        // The last class cannot be switched off.
        g.toggle(CharClass::Digits);
        g.toggle(CharClass::Lower);
        assert!(g.password.lower);

        g.set_tab(GenTab::Passphrase);
        g.set_words(2);
        assert_eq!(g.passphrase.words, 3);
        g.set_separator('.');
        g.toggle_number();
        g.toggle_capitalize();
        assert_eq!(
            g.passphrase,
            PassphraseSpec {
                words: 3,
                separator: '.',
                capitalize: false,
                number: false,
            }
        );
        let phrase = g.preview().expose_secret().to_owned();
        assert_eq!(phrase.split('.').count(), 3);
        assert!(
            phrase
                .chars()
                .all(|c| c == '.' || c == '-' || c.is_ascii_lowercase())
        );
    }
}
