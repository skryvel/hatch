//! How tall a window opens: as tall as the reader last left one.
//!
//! A window that is resized says how much of the screen the reader wants it
//! to have, and the next window is the one that hears it. It is written to
//! `prefs.toml` like a ticked box (see [`crate::prefs`]), and only the height
//! is: the width is what the side-by-side diff is measured against, and
//! [`super::WINDOW_SIZE`] says why it is what it is.
//!
//! # When it is written
//!
//! Not on every frame of a resize, which would be a rename of the file per
//! frame for as long as the edge is being dragged. A height is written once
//! it has held for [`SETTLE`], and at once if the window closes itself before
//! then. A window the daemon ends by killing it loses a height that had not
//! settled yet; the next resize says it again.
//!
//! A maximized, fullscreen or minimized window says nothing: its size is the
//! screen's, or nothing at all, and not a height anybody chose.

use std::time::{Duration, Instant};

/// The shortest a window opens at, whatever was remembered. Below this the
/// controls take most of the window and the panes get little room.
pub(crate) const MIN_HEIGHT: u32 = 480;

/// The tallest a window opens at: an 8K screen's height. A remembered value
/// past it is a file that went wrong, not a choice.
pub(crate) const MAX_HEIGHT: u32 = 4320;

/// How long a height must hold before it is written down.
pub(crate) const SETTLE: Duration = Duration::from_millis(500);

/// The height a window opens at: the remembered one, held to
/// [`MIN_HEIGHT`]..=[`MAX_HEIGHT`], or `default` when there is none.
pub(crate) fn opening(remembered: Option<u32>, default: f32) -> f32 {
    remembered.map_or(default, |height| height.clamp(MIN_HEIGHT, MAX_HEIGHT) as f32)
}

/// The height one frame shows, as it would be remembered, or `None` when the
/// window's state says it was not chosen.
///
/// `points` is the window's height in egui points and `zoom` egui's zoom
/// factor: the window is opened in logical pixels, which are points times the
/// zoom.
pub(crate) fn seen(points: f32, zoom: f32, unchosen: bool) -> Option<u32> {
    let logical = (points * zoom).round();
    if unchosen || !logical.is_finite() || logical < 1.0 {
        return None;
    }
    Some((logical as u32).clamp(MIN_HEIGHT, MAX_HEIGHT))
}

/// What a window has written down about its height, and what it is waiting
/// to.
#[derive(Debug)]
pub(crate) struct HeightWatch {
    /// The height the file is known to say, or the window opened at: a frame
    /// at this height has nothing to write.
    written: u32,
    /// A different height, and when it was first seen.
    pending: Option<(u32, Instant)>,
}

impl HeightWatch {
    /// A window that opened `opened_at` tall.
    pub(crate) fn new(opened_at: f32) -> HeightWatch {
        HeightWatch { written: opened_at.round() as u32, pending: None }
    }

    /// One frame's look at the window, and the height to write if one has
    /// now held for [`SETTLE`].
    pub(crate) fn see(&mut self, seen: Option<u32>, now: Instant) -> Option<u32> {
        match seen {
            Some(height) if height != self.written => {
                if self.pending.map(|(waiting, _)| waiting) != Some(height) {
                    self.pending = Some((height, now));
                }
            }
            _ => self.pending = None,
        }
        let (height, since) = self.pending?;
        (now.saturating_duration_since(since) >= SETTLE).then(|| self.wrote(height))
    }

    /// The height still settling, to write now because the window is going.
    pub(crate) fn flush(&mut self) -> Option<u32> {
        let (height, _) = self.pending?;
        Some(self.wrote(height))
    }

    /// How long until a pending height has held for [`SETTLE`], for the
    /// frame that has to be drawn to notice.
    pub(crate) fn due_in(&self, now: Instant) -> Option<Duration> {
        self.pending.map(|(_, since)| SETTLE.saturating_sub(now.saturating_duration_since(since)))
    }

    fn wrote(&mut self, height: u32) -> u32 {
        self.written = height;
        self.pending = None;
        height
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remembered_height_is_held_to_what_a_window_can_use() {
        assert_eq!(opening(None, 700.0), 700.0);
        assert_eq!(opening(Some(900), 700.0), 900.0);
        assert_eq!(opening(Some(10), 700.0), MIN_HEIGHT as f32);
        assert_eq!(opening(Some(u32::MAX), 700.0), MAX_HEIGHT as f32);
    }

    #[test]
    fn a_height_is_counted_in_the_pixels_a_window_is_opened_in() {
        assert_eq!(seen(720.0, 1.25, false), Some(900));
        assert_eq!(seen(899.6, 1.0, false), Some(900));
        assert_eq!(seen(100.0, 1.0, false), Some(MIN_HEIGHT));
        assert_eq!(seen(900.0, 1.0, true), None, "a maximized window chose nothing");
        assert_eq!(seen(0.0, 1.0, false), None, "a window with no height chose nothing");
        assert_eq!(seen(f32::NAN, 1.0, false), None);
    }

    #[test]
    fn a_height_is_written_once_it_has_held_and_not_before() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut watch = HeightWatch::new(700.0);
        assert_eq!(watch.see(Some(700), at(0)), None, "the opening height is not news");
        assert_eq!(watch.due_in(at(0)), None);

        // Dragged: every frame a new height, so nothing settles.
        for (ms, height) in [(10, 720), (20, 760), (300, 800)] {
            assert_eq!(watch.see(Some(height), at(ms)), None);
        }
        assert_eq!(watch.due_in(at(400)), Some(Duration::from_millis(400)));
        assert_eq!(watch.see(Some(800), at(799)), None);
        assert_eq!(watch.see(Some(800), at(800)), Some(800));
        assert_eq!(watch.see(Some(800), at(2000)), None, "written once");
    }

    #[test]
    fn a_maximized_frame_drops_a_height_that_had_not_settled() {
        let start = Instant::now();
        let mut watch = HeightWatch::new(700.0);
        watch.see(Some(800), start);
        assert_eq!(watch.see(None, start + Duration::from_millis(100)), None);
        assert_eq!(watch.see(None, start + SETTLE * 4), None);
        assert_eq!(watch.flush(), None);
    }

    #[test]
    fn a_closing_window_writes_what_was_still_settling() {
        let start = Instant::now();
        let mut watch = HeightWatch::new(700.0);
        assert_eq!(watch.flush(), None, "nothing changed");
        watch.see(Some(640), start);
        assert_eq!(watch.flush(), Some(640));
        assert_eq!(watch.see(Some(640), start + SETTLE), None);
    }
}
