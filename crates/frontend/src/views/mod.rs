pub mod home;
pub use home::home_view;

pub mod paste;
pub use paste::paste_view;

pub mod docs;
pub use docs::docs_view;

pub mod benchmark;
pub use benchmark::benchmark_view;

pub mod changelog;
pub use changelog::changelog_section;

pub mod layout;
pub mod local;
pub use layout::app_layout;
pub use local::local_view;
