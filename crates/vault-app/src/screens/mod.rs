//! Top-level screens (specs/05-ui.md §2).

mod backup;
mod choose;
pub(crate) mod help;
mod item_window;
mod main;
mod security;
pub(crate) mod settings;
pub(crate) mod unlock;

pub use backup::open_backup_window;
pub(crate) use backup::unlock_backup;
#[cfg(test)]
pub(crate) use choose::AllForgetForTests;
pub use choose::ChooseScreen;
pub use item_window::open_item_window;
#[cfg(test)]
pub(crate) use main::AllArrowsForTests;
pub use main::icon_view;
pub use main::{ColumnsResized, MainScreen};
#[cfg(test)]
pub use main::{detail_placeholder, list_placeholder};
pub use settings::SettingsView;
pub use unlock::UnlockScreen;
