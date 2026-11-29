//! Shared SBM Manager palette and container/button styles matching `sbm-ui` and `sbm-gfx`.

use iced::theme::Palette;
use iced::widget::{button, container};
use iced::{Background, Border, Color, Theme};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Appearance {
    pub dark: bool,
    pub high_contrast: bool,
    /// Opt-in cool tint for surfaces and the accent. Off keeps the window black and white.
    pub tinted: bool,
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            dark: true,
            high_contrast: false,
            tinted: false,
        }
    }
}

impl Appearance {
    pub fn label(self) -> &'static str {
        match (self.dark, self.high_contrast) {
            (true, false) => "Dark",
            (false, false) => "Light",
            (true, true) => "HC Dark",
            (false, true) => "HC Light",
        }
    }

    pub fn muted_color(self) -> Color {
        if !self.tinted {
            return if self.dark {
                if self.high_contrast {
                    Color::from_rgb8(0xE8, 0xE8, 0xE8)
                } else {
                    Color::from_rgb8(0xA3, 0xA3, 0xA3)
                }
            } else if self.high_contrast {
                Color::from_rgb8(0x22, 0x22, 0x22)
            } else {
                Color::from_rgb8(0x5C, 0x5C, 0x5C)
            };
        }
        match (self.dark, self.high_contrast) {
            (true, false) => Color::from_rgb8(0x9A, 0xA6, 0xB2),
            (false, false) => Color::from_rgb8(0x52, 0x5E, 0x69),
            (true, true) => Color::from_rgb8(0xD2, 0xDC, 0xE6),
            (false, true) => Color::from_rgb8(0x2B, 0x33, 0x3C),
        }
    }

    pub fn surface_color(self) -> Color {
        if !self.tinted {
            return if self.dark {
                Color::from_rgb8(0x16, 0x16, 0x16)
            } else {
                Color::from_rgb8(0xFF, 0xFF, 0xFF)
            };
        }
        match (self.dark, self.high_contrast) {
            (true, false) => Color::from_rgb8(0x17, 0x1D, 0x26),
            (false, false) => Color::from_rgb8(0xFF, 0xFF, 0xFF),
            (true, true) => Color::from_rgb8(0x0B, 0x0E, 0x13),
            (false, true) => Color::from_rgb8(0xF8, 0xFA, 0xFC),
        }
    }

    pub fn elevated_surface_color(self) -> Color {
        if !self.tinted {
            return if self.dark {
                Color::from_rgb8(0x22, 0x22, 0x22)
            } else {
                Color::from_rgb8(0xF2, 0xF2, 0xF2)
            };
        }
        match (self.dark, self.high_contrast) {
            (true, false) => Color::from_rgb8(0x1E, 0x26, 0x33),
            (false, false) => Color::from_rgb8(0xE8, 0xEE, 0xF5),
            (true, true) => Color::from_rgb8(0x14, 0x1A, 0x22),
            (false, true) => Color::from_rgb8(0xE2, 0xE8, 0xF0),
        }
    }

    pub fn border_color(self) -> Color {
        if !self.tinted {
            return if self.high_contrast {
                if self.dark {
                    Color::from_rgb8(0xFF, 0xFF, 0xFF)
                } else {
                    Color::from_rgb8(0x00, 0x00, 0x00)
                }
            } else if self.dark {
                Color::from_rgb8(0x3A, 0x3A, 0x3A)
            } else {
                Color::from_rgb8(0xD4, 0xD4, 0xD4)
            };
        }
        match (self.dark, self.high_contrast) {
            (true, false) => Color::from_rgb8(0x2A, 0x34, 0x44),
            (false, false) => Color::from_rgb8(0xD0, 0xD8, 0xE2),
            (true, true) => Color::from_rgb8(0x6B, 0x7A, 0x8F),
            (false, true) => Color::from_rgb8(0x3B, 0x44, 0x52),
        }
    }

    pub fn palette(self) -> Palette {
        if !self.tinted {
            return if self.dark {
                Palette {
                    background: Color::from_rgb8(0x00, 0x00, 0x00),
                    text: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                    primary: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                    success: Color::from_rgb8(0x3D, 0xDC, 0x97),
                    warning: Color::from_rgb8(0xE6, 0xB4, 0x50),
                    danger: Color::from_rgb8(0xFF, 0x5D, 0x5D),
                }
            } else {
                Palette {
                    background: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                    text: Color::from_rgb8(0x00, 0x00, 0x00),
                    primary: Color::from_rgb8(0x11, 0x11, 0x11),
                    success: Color::from_rgb8(0x0D, 0x7A, 0x4F),
                    warning: Color::from_rgb8(0x9A, 0x67, 0x00),
                    danger: Color::from_rgb8(0xC5, 0x22, 0x1F),
                }
            };
        }
        match (self.dark, self.high_contrast) {
            (true, false) => Palette {
                background: Color::from_rgb8(0x10, 0x14, 0x1A),
                text: Color::from_rgb8(0xF2, 0xF5, 0xF8),
                primary: Color::from_rgb8(0x4C, 0x8D, 0xFF),
                success: Color::from_rgb8(0x3D, 0xDC, 0x97),
                warning: Color::from_rgb8(0xE6, 0xB4, 0x50),
                danger: Color::from_rgb8(0xFF, 0x5D, 0x5D),
            },
            (false, false) => Palette {
                background: Color::from_rgb8(0xF3, 0xF5, 0xF8),
                text: Color::from_rgb8(0x1A, 0x1D, 0x21),
                primary: Color::from_rgb8(0x0B, 0x57, 0xD0),
                success: Color::from_rgb8(0x0D, 0x7A, 0x4F),
                warning: Color::from_rgb8(0x9A, 0x67, 0x00),
                danger: Color::from_rgb8(0xC5, 0x22, 0x1F),
            },
            (true, true) => Palette {
                background: Color::from_rgb8(0x00, 0x00, 0x00),
                text: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                primary: Color::from_rgb8(0x7A, 0xB8, 0xFF),
                success: Color::from_rgb8(0x5E, 0xF2, 0xB0),
                warning: Color::from_rgb8(0xFF, 0xD8, 0x66),
                danger: Color::from_rgb8(0xFF, 0x80, 0x80),
            },
            (false, true) => Palette {
                background: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                text: Color::from_rgb8(0x00, 0x00, 0x00),
                primary: Color::from_rgb8(0x00, 0x3B, 0x99),
                success: Color::from_rgb8(0x00, 0x5C, 0x36),
                warning: Color::from_rgb8(0x7A, 0x4A, 0x00),
                danger: Color::from_rgb8(0x9E, 0x00, 0x00),
            },
        }
    }

    pub fn theme(self) -> Theme {
        Theme::custom(format!("SBM {}", self.label()), self.palette())
    }

    pub fn card_style(self, accent: Option<Color>) -> impl Fn(&Theme) -> container::Style {
        let bg = self.surface_color();
        let border_color = accent.unwrap_or_else(|| self.border_color());
        let width = if accent.is_some() { 1.5 } else { 1.0 };
        move |_| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_color,
                width,
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }

    #[allow(dead_code)]
    pub fn code_box_style(self) -> impl Fn(&Theme) -> container::Style {
        let bg = self.elevated_surface_color();
        let border_color = self.border_color();
        move |_| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }

    pub fn pill_style(self, fg: Color) -> impl Fn(&Theme) -> container::Style {
        let bg = Color { a: 0.14, ..fg };
        let border_color = Color { a: 0.45, ..fg };
        move |_| container::Style {
            text_color: Some(fg),
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 999.0.into(),
            },
            ..Default::default()
        }
    }

    pub fn selectable_card_button(
        self,
        selected: bool,
    ) -> impl Fn(&Theme, button::Status) -> button::Style {
        let pal = self.palette();
        let normal_bg = self.surface_color();
        let hover_bg = self.elevated_surface_color();
        let border_normal = self.border_color();
        move |_, status| {
            let is_hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if selected {
                    Color {
                        a: if self.dark { 0.16 } else { 0.10 },
                        ..pal.primary
                    }
                } else if is_hover {
                    hover_bg
                } else {
                    normal_bg
                })),
                text_color: pal.text,
                border: Border {
                    color: if selected {
                        pal.primary
                    } else if is_hover {
                        Color {
                            a: 0.6,
                            ..pal.primary
                        }
                    } else {
                        border_normal
                    },
                    width: if selected { 2.0 } else { 1.0 },
                    radius: 10.0.into(),
                },
                ..Default::default()
            }
        }
    }
}
