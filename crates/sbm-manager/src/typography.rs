//! Bundled Atkinson Hyperlegible Next & Mono typography roles matching SBM Core & UEFI.

use iced::Font;
use iced::font::{Family, Weight};
use iced::widget::{Text, text};

pub const ATKINSON_NEXT_REGULAR_BYTES: &[u8] =
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf");

pub const ATKINSON_NEXT_SEMIBOLD_BYTES: &[u8] =
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-SemiBold.ttf");

pub const ATKINSON_MONO_REGULAR_BYTES: &[u8] =
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf");

pub const ATKINSON_NEXT_REGULAR: Font = Font {
    family: Family::Name("Atkinson Hyperlegible Next"),
    weight: Weight::Normal,
    ..Font::DEFAULT
};

pub const ATKINSON_NEXT_SEMIBOLD: Font = Font {
    family: Family::Name("Atkinson Hyperlegible Next"),
    weight: Weight::Semibold,
    ..Font::DEFAULT
};

pub const ATKINSON_MONO_REGULAR: Font = Font {
    family: Family::Name("Atkinson Hyperlegible Mono"),
    weight: Weight::Normal,
    ..Font::DEFAULT
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextRole {
    Display,
    Heading,
    Subheading,
    Body,
    Caption,
    Technical,
}

pub fn role_text<'a>(content: impl text::IntoFragment<'a>, role: TextRole) -> Text<'a> {
    let (font, size) = match role {
        TextRole::Display => (ATKINSON_NEXT_SEMIBOLD, 24.0),
        TextRole::Heading => (ATKINSON_NEXT_SEMIBOLD, 17.5),
        TextRole::Subheading => (ATKINSON_NEXT_SEMIBOLD, 14.5),
        TextRole::Body => (ATKINSON_NEXT_REGULAR, 14.5),
        TextRole::Caption => (ATKINSON_NEXT_REGULAR, 12.5),
        TextRole::Technical => (ATKINSON_MONO_REGULAR, 12.5),
    };
    text(content).font(font).size(size)
}
