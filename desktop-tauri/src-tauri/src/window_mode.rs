//! Port of `original/desktop/window-mode.cjs` (47 lines): where the window
//! goes when switching between the full dashboard and the compact portrait
//! view. Pure functions over work areas, same constants and rounding.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

pub const COMPACT_WIDTH: f64 = 380.0;
pub const COMPACT_HEIGHT: f64 = 720.0;
pub const COMPACT_MIN_WIDTH: f64 = 320.0;
pub const COMPACT_MIN_HEIGHT: f64 = 460.0;
pub const COMPACT_MAX_WIDTH: f64 = 560.0;
pub const FULL_MIN_WIDTH: f64 = 880.0;
pub const FULL_MIN_HEIGHT: f64 = 650.0;
pub const FULL_WIDTH: f64 = 1430.0;
pub const FULL_HEIGHT: f64 = 970.0;
const MARGIN: f64 = 16.0;

fn sane(n: f64) -> bool {
    n.is_finite() && n.abs() < 100_000.0
}

/// A saved rectangle is only used when every number is sensible and it is
/// not smaller than the window may be.
pub fn clean_bounds(b: Option<Bounds>, min_width: f64, min_height: f64) -> Option<Bounds> {
    let b = b?;
    if ![b.x, b.y, b.width, b.height].iter().all(|n| sane(*n))
        || b.width < min_width
        || b.height < min_height
    {
        return None;
    }
    Some(Bounds {
        x: b.x.round(),
        y: b.y.round(),
        width: b.width.round(),
        height: b.height.round(),
    })
}

/// The full window's first size: as large as intended, never larger than
/// the main display's work area, centred in it.
pub fn default_full(area: Bounds) -> Bounds {
    let width = FULL_WIDTH.min(area.width);
    let height = FULL_HEIGHT.min(area.height);
    Bounds {
        x: area.x + ((area.width - width) / 2.0).round(),
        y: area.y + ((area.height - height) / 2.0).round(),
        width,
        height,
    }
}

/// Shrinks a window bigger than the display holding most of it and moves
/// it back inside that display.
pub fn fit_to_area(b: Bounds, areas: &[Bounds]) -> Bounds {
    let overlap = |a: &Bounds| {
        ((b.x + b.width).min(a.x + a.width) - b.x.max(a.x)).max(0.0)
            * ((b.y + b.height).min(a.y + a.height) - b.y.max(a.y)).max(0.0)
    };
    let area = areas.iter().fold(
        &areas[0],
        |best, a| if overlap(a) > overlap(best) { a } else { best },
    );
    let width = b.width.min(area.width);
    let height = b.height.min(area.height);
    Bounds {
        x: b.x.max(area.x).min(area.x + area.width - width),
        y: b.y.max(area.y).min(area.y + area.height - height),
        width,
        height,
    }
}

/// Reachable when enough of it lies on a connected display to grab it.
pub fn reachable(b: Bounds, areas: &[Bounds]) -> bool {
    areas.iter().any(|a| {
        (b.x + b.width).min(a.x + a.width) - b.x.max(a.x) >= 120.0
            && (b.y + b.height).min(a.y + a.height) - b.y.max(a.y) >= 80.0
    })
}

/// First time in compact view: down the right edge of the main display,
/// centred vertically, shrunk to fit a small screen.
pub fn default_compact(area: Bounds) -> Bounds {
    let width = COMPACT_WIDTH.min(COMPACT_MIN_WIDTH.max(area.width - 2.0 * MARGIN));
    let height = COMPACT_HEIGHT.min(COMPACT_MIN_HEIGHT.max(area.height - 2.0 * MARGIN));
    Bounds {
        x: area.x + area.width - width - MARGIN,
        y: area.y + ((area.height - height) / 2.0).round(),
        width,
        height,
    }
}

/// The compact window remembers position and size, clamped within portrait
/// bounds and fitted onto its display.
pub fn place_compact(saved: Option<Bounds>, areas: &[Bounds], primary: Bounds) -> Bounds {
    let Some(b) = clean_bounds(saved, COMPACT_MIN_WIDTH, COMPACT_MIN_HEIGHT) else {
        return default_compact(primary);
    };
    let clamped = Bounds {
        x: b.x,
        y: b.y,
        width: COMPACT_MAX_WIDTH.min(COMPACT_MIN_WIDTH.max(b.width)),
        height: COMPACT_MIN_HEIGHT.max(b.height),
    };
    if reachable(clamped, areas) {
        fit_to_area(clamped, areas)
    } else {
        default_compact(primary)
    }
}

/// `None` means "no usable saved position": the caller keeps the window
/// where it is (or uses `default_full` at startup, as main.cjs does).
pub fn place_full(saved: Option<Bounds>, areas: &[Bounds]) -> Option<Bounds> {
    let b = clean_bounds(saved, FULL_MIN_WIDTH, FULL_MIN_HEIGHT)?;
    if reachable(b, areas) {
        Some(fit_to_area(b, areas))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AREA: Bounds = Bounds {
        x: 0.0,
        y: 0.0,
        width: 1920.0,
        height: 1040.0,
    };

    #[test]
    fn default_full_centres_and_clamps() {
        assert_eq!(
            default_full(AREA),
            Bounds {
                x: 245.0,
                y: 35.0,
                width: 1430.0,
                height: 970.0
            }
        );
        let small = Bounds {
            width: 1000.0,
            height: 700.0,
            ..AREA
        };
        assert_eq!(
            default_full(small),
            Bounds {
                x: 0.0,
                y: 0.0,
                width: 1000.0,
                height: 700.0
            }
        );
    }

    #[test]
    fn default_compact_hugs_right_edge() {
        assert_eq!(
            default_compact(AREA),
            Bounds {
                x: 1524.0,
                y: 160.0,
                width: 380.0,
                height: 720.0
            }
        );
    }

    #[test]
    fn clean_bounds_rejects_small_or_insane() {
        assert!(clean_bounds(None, 320.0, 460.0).is_none());
        let small = Bounds {
            x: 0.0,
            y: 0.0,
            width: 100.0,
            height: 720.0,
        };
        assert!(clean_bounds(Some(small), 320.0, 460.0).is_none());
        let nan = Bounds {
            x: f64::NAN,
            ..small
        };
        assert!(clean_bounds(Some(nan), 1.0, 1.0).is_none());
    }

    #[test]
    fn place_compact_clamps_width_and_falls_back_when_unreachable() {
        let wide = Bounds {
            x: 100.0,
            y: 100.0,
            width: 900.0,
            height: 720.0,
        };
        assert_eq!(place_compact(Some(wide), &[AREA], AREA).width, 560.0);
        let gone = Bounds {
            x: 9000.0,
            y: 0.0,
            width: 380.0,
            height: 720.0,
        };
        assert_eq!(
            place_compact(Some(gone), &[AREA], AREA),
            default_compact(AREA)
        );
    }

    #[test]
    fn place_full_none_without_usable_saved() {
        assert!(place_full(None, &[AREA]).is_none());
        let saved = Bounds {
            x: 10.0,
            y: 10.0,
            width: 1200.0,
            height: 800.0,
        };
        assert_eq!(place_full(Some(saved), &[AREA]), Some(saved));
    }
}
