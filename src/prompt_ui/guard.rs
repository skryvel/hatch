//! Typing guard.
//!
//! A prompt window appears while you are typing somewhere else. Wayland does
//! not let a client raise or focus itself, so hatch cannot promise the window
//! is on top, and it cannot promise the compositor did not just hand it your
//! keyboard. What it can promise is that the keystroke already in flight when
//! the window arrived does not decide anything.
//!
//! That promise is this module, and it is the only thing between a stray
//! Enter and a root command running on the machine.
//!
//! # The rule
//!
//! For [`GUARD`] after the window becomes able to receive input, every event
//! is inert. Not deferred — inert. An event that arrives while the guard is
//! closed is dropped where it is judged and is never delivered to anything,
//! then or later. [`Guard::pending_count`] exists so a test can say so out
//! loud: there is no queue to drain, and adding one would undo the module.
//!
//! # What starts the clock
//!
//! The window is created shut, not opened by a focus event that may never
//! arrive: on Wayland a client cannot focus itself, and a guard waiting for
//! news it may never get is not a guard. From there:
//!
//! * **Focus is gained** — the clock restarts at that instant, and [`GUARD`]
//!   later the window is live. This is the dangerous moment, not the
//!   window's creation: the click that granted focus, and the keys already
//!   travelling towards whatever held it before, all land now.
//! * **Focus is known to be absent** — the compositor never gave the window
//!   the keyboard, or took it away. The window then opens
//!   [`UNFOCUSED_GRACE`] after it was *created*, which is deliberately much
//!   longer: when hatch cannot tell whether a human is looking at it, that
//!   deserves more caution, not less. It is a floor, not a licence — it
//!   exists only so that a window nothing ever focuses is slow rather than
//!   dead, because a window that can never be operated cannot be denied
//!   either.
//!
//! So neither failure mode is open: a window that is never focused is
//! guarded for four times as long as one that is, and no window is guarded
//! forever.
//!
//! # One door
//!
//! [`Guard::classify`] is the only path from an input event to an action. The
//! egui layer does not read keys; it hands every event of the frame to
//! [`intercept`], which classifies each one and puts back into egui's own
//! queue only what the guard is willing for a widget to see. So the code the
//! tests below exercise is the code that ships, and there is no second path
//! that ships untested.
//!
//! Four things have to be true for that to hold, and all four are here:
//!
//! * **Enter and Escape are the guard's alone.** They are taken out of the
//!   frame whether or not the guard is open, so egui's "Space or Enter
//!   activates the focused widget" handling can never see one. What they
//!   mean is judged exactly: approving is Enter with *either* Control or
//!   Shift and nothing else at all, denying is Escape with nothing at all.
//!   Not a contains-check — Ctrl+Shift+Enter is neither of the two chords and
//!   is not what anybody meant by "approve", and someone part-way into a
//!   chord in another window must not find that half of it decided this one.
//! * **The two boxes have chords too, judged in the same place.** Alt+S and
//!   Alt+C flip "stream output to this window" and "close when I decide" —
//!   see [`toggle_chord`], which also says why something that decides nothing
//!   still waits the whole guard. They are chords rather than bare letters
//!   because the note field holds the text focus, and the letters themselves
//!   are left alone: what is taken out of the frame is `Alt+S`, never `s`.
//!   Once the note field is gone -- see [`Keyboard::Watching`] -- bare
//!   letters are available and are used, because there is nothing left on
//!   the window for them to be typed into.
//! * **The verdict buttons are not focusable.** egui only fakes a click on a
//!   focused widget, so a button that never holds focus cannot be activated
//!   by Space either — which is the hole that stripping Enter alone leaves
//!   open. See `verdict_buttons` in the parent module.
//! * **While the guard is closed the frame is emptied and the buttons are
//!   disabled.** egui computes pointer clicks before the frame's events reach
//!   us, so emptying the queue does not stop a mouse; a disabled widget
//!   reports neither a real click nor a fake one.
//!
//! # The same key in two phases
//!
//! A window is not one thing. It asks, then it runs, then it sits there with
//! a result on it while a person reads it, and the keyboard means different
//! things in each. Two rules keep that from becoming a trap, and every key
//! added to this module has to be held to both:
//!
//! * **A key bound in one phase must not mean something dangerous in
//!   another.** The window moves between phases while somebody is looking at
//!   it, and a reader who has learned that a key is harmless here must not
//!   find it approving something there. What makes that cheap to keep is that
//!   only one phase can approve at all: [`crate::prompt_ui::PromptState::decide`]
//!   answers in `AwaitingVerdict` alone and no phase returns to it, so a key
//!   that means nothing while the window is asking can be given a meaning
//!   afterwards without ever being able to acquire that one.
//! * **A key that means one thing must not mean another thing elsewhere
//!   unless the two phases look nothing alike and neither meaning is
//!   destructive.** [`COPY_CHORD`] and [`CLOSE_CHORD`] are the same two keys,
//!   and that is a decision rather than an accident: a window with Approve
//!   and Deny on it and a window showing what a finished command printed are
//!   not mistakable for each other, and neither ticking a box nor putting
//!   text on the clipboard can be regretted for long.
//!
//! [`Keyboard`] is where a phase says which set it is in, and it is asked
//! once per frame by the caller that knows the phase.
//!
//! # Once, not maybe
//!
//! An [`Action`] is a decision, not a suggestion. [`intercept`] *takes* the
//! events rather than reading them, so an event is judged exactly once even
//! if egui runs a second pass over the same frame, and a physical keypress
//! reaches egui once. Behind that, [`crate::prompt_ui::PromptState::decide`]
//! answers only while the window is awaiting a verdict and leaves that phase
//! on the way out, so even a doubled action costs one frame on the wire.

use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Modifiers};

/// How long input is inert after the window becomes able to receive it.
///
/// Deliberately a constant and not a config key. This is a safety property,
/// and a setting is an invitation to set it to zero — by a user in a hurry,
/// by an agent that can write the config file, or by whoever inherits both.
/// 750 ms is longer than the tail of a keystroke burst and shorter than the
/// time it takes to read what the window is asking. Public so that the number
/// is visible in the documentation; visible is not the same as adjustable.
pub const GUARD: Duration = Duration::from_millis(750);

/// How long a window the compositor never focused stays shut.
///
/// A constant for the same reason [`GUARD`] is, and four times as long on
/// purpose. This is the case where hatch does not know whether anyone is
/// looking at the window, so it is the case that deserves the most patience;
/// it is here only so that such a window eventually becomes operable rather
/// than being a dialog nobody can answer or dismiss.
pub const UNFOCUSED_GRACE: Duration = Duration::from_secs(3);

/// How soon the second `Alt+A` has to follow the first to approve.
///
/// A second, which is slow for a double tap and quick for anything else. Past
/// it the next press is a first one again, so a slip that pressed `Alt+A`
/// once cannot lie in wait for another slip minutes later. See
/// [`APPROVE_CHORD`].
pub const TWICE_WITHIN: Duration = Duration::from_secs(1);

/// What the Approve button says the keyboard shortcuts are.
///
/// Here rather than beside the button, because a shortcut nobody can see is a
/// shortcut nobody has, and a shortcut printed loosely is worse than none: a
/// reader who is told "Ctrl+Enter" and finds that Ctrl+Shift+Enter works too
/// has learned that the window is approximate about what it accepts. It is
/// not. [`approves`] is the rule, and this string names exactly what it takes
/// and nothing else.
///
/// # Why all three are printed, a chord per line
///
/// There are three chords and one button, so the label either names them all
/// or hides one. It names them all: a shortcut that works and is not written
/// down is exactly the state this label was added to end, and adding an
/// undocumented one would be undoing that while claiming to extend it.
///
/// # Why there is a third at all
///
/// Both Enter chords need the right hand. A reader whose right hand is on
/// the mouse -- which is most of them, most of the time, because that is
/// where the buttons are -- has no keyboard approval at all, and the whole
/// point of putting these on the button was that answering should not cost a
/// trip across the desk. `Alt+A` is reachable by the left hand alone, with
/// the thumb on Alt rather than a little finger stretched to Control.
///
/// It was `Ctrl+Alt+A`, and on KDE Plasma that never reached the window:
/// KWin binds it by default (Activate Window Demanding Attention) and takes
/// the key before any application sees it. `Ctrl+Alt` is the combination
/// desktops claim, which is why [`toggle_chord`] refuses it too. A desktop
/// that does grab this one means the chord does not work and nothing else
/// happens either. It cannot misfire, only fail to fire, and the two Enter
/// chords are still there.
///
/// # Why twice
///
/// The typing guard stops keys that were in flight when the window appeared;
/// it does nothing about a slip by somebody already using the window, and A
/// is the key beside S, whose `Alt+S` is a box. A finger that lands one key
/// over on its way to that box presses `Alt+A` once, and once does nothing.
/// The second press has to come within [`TWICE_WITHIN`], with no other key
/// between them, and a held key is one press however long it repeats. The
/// window losing focus, or a new question appearing on it, forgets a first
/// press.
///
/// It was `Alt+Shift+A`, one press: safe against the same slip, and a
/// stretch for a hand that already has the thumb on Alt. That chord does
/// nothing now.
///
/// # Why macOS has another
///
/// On macOS, Option is how a layout types a second letter: `Option+A` is
/// `å` and `Option+Shift+A` is `Å`. The window takes the key press, but the
/// letter comes as a separate event and reaches the note field, so each try
/// at the chord typed `å` into the note. Command is the modifier that types
/// nothing there: egui drops the text of any key pressed with it. So on
/// macOS the third chord is `Cmd+Shift+A`, pressed once, and `Option+A` is
/// a letter again. Not `Cmd+A`, which selects all the text in a field. The
/// Shift is what stops a slip: a finger that slides off `Option+S` onto A
/// is not holding Command and Shift. It is `Alt+Shift+A` from before this
/// chord was pressed twice, with the modifier macOS keeps for commands. See
/// [`LeftHand`].
///
/// The guard counts Command and Control as one modifier, so `Ctrl+Shift+A`
/// also approves on macOS, as `Cmd+Enter` already did. The label names
/// Command, because that is the key under a Mac user's thumb.
///
/// One line was tried first and does not fit. The hint may not widen the
/// button — the two buttons that decide are centred in a rect measured from
/// the button minimum, and a hint that outgrew it would move them.
/// `Ctrl/Shift+Enter` overflows
/// that minimum at the smaller font sizes a reader may configure, and the
/// alternatives that do fit on one line are abbreviations — a `⇧` or a `↵`,
/// which is a glyph gamble and a puzzle in a window whose whole job is to be
/// unambiguous. Short lines fit at every size and spell every chord out.
///
/// So the label is a chord per line. That it still fits the button the window
/// already had — in height as well as width, which is what the third line
/// spends — is
/// `the_shortcut_hints_fit_the_buttons_that_were_already_there`;
/// `the_buttons_name_exactly_the_chords_the_guard_takes` reads it the way a
/// user does — every line — and holds the rule to it, so the two cannot drift
/// apart.
pub const APPROVE_CHORD: &str = LeftHand::HERE.approve_chord();

/// What the send button says while a review editor holds the keyboard, where
/// Shift+Enter is a line break. See [`Guard::classify`].
pub const APPROVE_CHORD_COMPOSING: &str = LeftHand::HERE.approve_chord_composing();

/// The approval chord for the left hand, which is the one chord that is not
/// the same on every platform. See [`APPROVE_CHORD`] for why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftHand {
    /// `Alt+A`, pressed twice. Everywhere but macOS.
    AltATwice,
    /// `Cmd+Shift+A`, pressed once. macOS, where Option types letters.
    CmdShiftA,
}

impl LeftHand {
    /// The one this build takes. A value rather than a `cfg` in the guard,
    /// so the tests here hold the macOS rule to its label as well.
    pub const HERE: LeftHand = match cfg!(target_os = "macos") {
        true => LeftHand::CmdShiftA,
        false => LeftHand::AltATwice,
    };

    /// What the Approve button says, with this chord on its last line.
    pub const fn approve_chord(self) -> &'static str {
        match self {
            LeftHand::AltATwice => "Ctrl+Enter\nShift+Enter\nAlt+A twice",
            LeftHand::CmdShiftA => "Ctrl+Enter\nShift+Enter\nCmd+Shift+A",
        }
    }

    /// The same, while a review editor holds the keyboard.
    pub const fn approve_chord_composing(self) -> &'static str {
        match self {
            LeftHand::AltATwice => "Ctrl+Enter\nAlt+A twice",
            LeftHand::CmdShiftA => "Ctrl+Enter\nCmd+Shift+A",
        }
    }
}

/// What the Deny button says the keyboard shortcut is.
///
/// Bare, and the label says so by naming no modifier at all: Escape with
/// anything held is [`Action::Ignored`]. Pinned to the rule alongside
/// [`APPROVE_CHORD`].
pub const DENY_CHORD: &str = "Esc";

/// What toggles "stream output to this window".
///
/// A modifier chord and not a bare letter, because the note field has the
/// text focus and a window where `s` means something other than the letter
/// `s` is a window that eats what you type into it. Alt, because Ctrl+S and
/// Ctrl+C are already two of the most reflexive chords on a keyboard and
/// neither of them means this.
pub const STREAM_CHORD: &str = "Alt+S";

/// What toggles "close when I decide". Alt, for [`STREAM_CHORD`]'s reasons.
pub const CLOSE_CHORD: &str = "Alt+C";

/// What toggles "show me the output before it is sent". Alt, for
/// [`STREAM_CHORD`]'s reasons, and `R` for *review* -- `S` and `O` are both
/// taken, by the stream box here and by Keep in the watching phase.
pub const REVIEW_CHORD: &str = "Alt+R";

/// What toggles "wrap long lines" over a command's output.
///
/// Alt, for [`STREAM_CHORD`]'s reasons, though the box is only on windows
/// with no field to type in: the same chord on every box keeps one rule for
/// all of them. `W` for *wrap*; nothing else on those windows uses it.
pub const WRAP_CHORD: &str = "Alt+W";

/// What keeps the window, printed on the button that does the same thing.
///
/// Three keys for one action, which is more than anything else here gets, and
/// deliberately so: keeping is the only control in hatch with a deadline on
/// it. Ten seconds of countdown mid-read, and until now the only way to stop
/// it was to find the mouse. So it is given a target wide enough to be hit
/// without looking -- a letter under either hand, and the largest key on the
/// keyboard.
///
/// Bare letters, which nothing in the verdict phase may be: this button
/// exists only on a window with no text field left on it. See [`Keyboard`].
///
/// Two lines for the same reason [`APPROVE_CHORD`] has two: the hint may not
/// widen the button, and three keys on one line does not fit the width the
/// button already had at every font size a reader may configure.
pub const KEEP_KEYS: &str = "E, O\nSpace";

/// What copies the output, printed on the button that does the same thing.
///
/// The same two keys as [`CLOSE_CHORD`], which is a collision and an accepted
/// one: see "The same key in two phases" above. The phases look nothing
/// alike, nothing on either side is destructive, and the alternative is a
/// third chord for a window that has two.
///
/// It takes the output and not the command, although the finished window
/// offers both. The output is the thing the reader is looking at and the
/// thing they stayed for; the command is a line they can also read on the
/// screen, and a shortcut that copied the wrong one of the two would be
/// worse than no shortcut. One meaning per chord, so only one of the two
/// buttons names it.
pub const COPY_CHORD: &str = "Alt+C";

/// What pages the output under review, or the command or diff being
/// approved, printed where that text is.
///
/// Not on a button, because there is no button: paging is the one thing this
/// window does that has no control to hang a label off. So it is a line of
/// its own beside the panes, which is the same promise kept the only way it
/// can be kept here -- a shortcut nobody can see is a shortcut nobody has.
/// At an approval it ends the line that says rows are out of sight, which is
/// shown exactly when there is something to page to.
///
/// Space is what every pager in the world uses, and Shift+Space is what every
/// one of them uses to go back. Neither collides with the bare letters of a
/// watched window: those are a different phase, and [`Keyboard`] is how this
/// module is told which one it is in.
pub const PAGE_KEYS: &str = "Space pages down, Shift+Space back up.";

/// What the window should do about one input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing. The event is dropped here: no widget sees it, and nothing
    /// delivers it later.
    Ignored,
    /// Not the guard's business. Hand it back to the widgets.
    Passthrough,
    /// Move the output on this window by a screenful.
    ///
    /// Decides nothing and changes nothing outside the window, which is why
    /// it is the one action here that can be repeated freely.
    Scroll(Page),
    /// A human asked to approve.
    Approve,
    /// A human asked to deny.
    Deny,
    /// A human asked to flip one of the boxes. Decides nothing by itself.
    Toggle(Toggle),
    /// A human asked to keep the window: no countdown, no closing on its own.
    ///
    /// Only ever produced in [`Keyboard::Watching`], so it cannot arrive at a
    /// window that still has a question on it.
    Keep,
    /// A human asked for what the window is showing, on the clipboard.
    Copy,
}

/// What the window has on it this frame, as far as the keyboard is concerned.
///
/// The phase is the drawing half's business and this is the one thing about it
/// the guard has to know: whether there is somewhere on the window for a
/// letter to be typed. It is a parameter rather than something read from a
/// state machine because this module owns no state of the window's -- see
/// "One door" -- and because a test then says which kind of window it is
/// asking about out loud.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keyboard {
    /// A window that is asking. The note field holds the text focus, so `s`
    /// is the letter `s`, `e` is the letter `e`, and only chords can mean
    /// anything else.
    Asking,
    /// A window that is showing rather than asking: the command is running,
    /// or it has finished and the result is on screen. There is no text
    /// field on it -- the note went with the question -- so bare letters are
    /// free, and the things they do are keeping the window, putting its
    /// output on the clipboard and closing it.
    Watching,
    /// A window that is asking, with one of its *multiline* editors holding
    /// the keyboard.
    ///
    /// Everything [`Keyboard::Asking`] means, and one key more: a bare Enter
    /// is a character. It is the single exemption in this module and it is
    /// narrow on purpose -- the caller asks egui which widget has focus, not
    /// merely whether the window is in an editing mode, because being in the
    /// mode is not the same as the keypress going into text rather than into
    /// a button.
    ///
    /// The approve chords still approve. A reader who has learned that
    /// Ctrl+Enter sends must not find that it types a newline because their
    /// cursor happened to be in a field.
    Composing,
    /// A window that is asking with *nothing* on it holding the keyboard.
    ///
    /// Everything [`Keyboard::Asking`] means, and one key more: Space pages
    /// the text being decided about down -- the output at a review, the
    /// command or the diff at an approval -- and Shift+Space pages it back up. It is a separate
    /// state and not a rule inside `Asking` because the difference is the
    /// whole safety of it — this window has text fields and checkboxes on it,
    /// and Space belongs to whichever of them has the keyboard whenever one
    /// does. Only when none does is it free to mean something else.
    ///
    /// Asked of egui, like [`Keyboard::Composing`], and for the same reason.
    /// Every button here is unfocusable, so anything holding the keyboard is
    /// a control Space would otherwise be typing into or activating.
    Reading,
}

/// Which of the window's boxes a chord flips.
///
/// Only two of the three. The terminal box has no chord, and that absence is
/// a decision: it is the one control on this window that changes how the
/// command *executes* rather than what the reader sees, and a control like
/// that should cost a deliberate click rather than two keys pressed together.
/// See `crate::prefs::Prefs`, which sets out the same difference for the
/// preference the box writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toggle {
    /// "Stream output to this window".
    Stream,
    /// "Close when I decide".
    Close,
    /// "Show me the output before it is sent".
    Review,
    /// "Wrap long lines", over the output of a watched run and over the
    /// output on the review screen.
    Wrap,
}

/// The window's guard against input it did not mean.
///
/// Every method takes the instant to judge by, so the whole of this module is
/// tested without sleeping and without a display.
#[derive(Debug)]
pub struct Guard {
    /// When the window was made. The one instant that is always known, and
    /// what [`UNFOCUSED_GRACE`] is measured from.
    created_at: Instant,
    /// When the window was last told it can receive input, or `None` once it
    /// has been told it cannot. `None` is not "shut forever" — it is
    /// "governed by the grace period instead".
    armed_at: Option<Instant>,
    /// When `Alt+A` was pressed once, while that press still counts as the
    /// first of two. See [`APPROVE_CHORD`].
    alt_a_at: Option<Instant>,
    /// Which chord the left hand approves with. [`LeftHand::HERE`] but in
    /// tests.
    left_hand: LeftHand,
}

impl Guard {
    /// A guard for a window that has just been created: shut, and counting.
    ///
    /// The clock starts here rather than at a focus event, because a window
    /// can be given focus before it has drawn a frame and a guard waiting for
    /// news it may already have missed is not a guard. What the window is
    /// then told overrides this: focus gained restarts the clock, and focus
    /// known to be absent hands the window to [`UNFOCUSED_GRACE`]. Since the
    /// integration reports focus every frame — see [`intercept`] — this
    /// starting assumption only governs the first frame or two.
    pub fn new(now: Instant) -> Guard {
        Guard::taking(now, LeftHand::HERE)
    }

    /// The same, approving with `left_hand`: how a test here judges the
    /// other platform's chord.
    pub fn taking(now: Instant, left_hand: LeftHand) -> Guard {
        Guard { created_at: now, armed_at: Some(now), alt_a_at: None, left_hand }
    }

    /// The window can receive input again. Restart the clock.
    ///
    /// This is the dangerous instant, not the window's creation: the click
    /// that gave the window focus, and the keys that were already travelling
    /// towards whatever had it before, land now.
    pub fn focus_gained(&mut self, now: Instant) {
        self.armed_at = Some(now);
        self.alt_a_at = None;
    }

    /// A second question has appeared on a window that already had its first
    /// one answered. Shut, and counting again.
    ///
    /// The review screen is this: it appears when a command finishes, which is
    /// whenever the command finishes, and the reader may be typing in another
    /// window at that moment for exactly the reason the first guard exists.
    /// The keys it answers to are the approve chord and Escape again, and a
    /// burst of typing that reached it must not be what sends a command's
    /// output to the agent.
    ///
    /// Both clocks start again. A window that holds focus is shut for
    /// [`GUARD`] from now; one that does not is shut for [`UNFOCUSED_GRACE`]
    /// from now, not from when it was created minutes ago — an unfocused
    /// window whose grace was long spent would otherwise open at once.
    pub fn question_changed(&mut self, now: Instant) {
        self.created_at = now;
        if self.armed_at.is_some() {
            self.armed_at = Some(now);
        }
        self.alt_a_at = None;
    }

    /// The window cannot receive input, and hatch has been told so.
    ///
    /// `now` is taken for symmetry and ignored on purpose: what governs an
    /// unfocused window is [`UNFOCUSED_GRACE`] from when it was created, not
    /// a period starting at the loss. Recording the loss instant would let a
    /// window that flickers out of focus restart its own long timer over and
    /// over and never open.
    pub fn focus_lost(&mut self, _now: Instant) {
        self.armed_at = None;
        self.alt_a_at = None;
    }

    /// Whether input is being acted on yet.
    ///
    /// The boundary belongs to the closed side: at exactly the guard's length
    /// the window is still shut. Ties go to the safe answer.
    pub fn is_open(&self, now: Instant) -> bool {
        match self.armed_at {
            Some(armed) => now.duration_since(armed) > GUARD,
            None => now.duration_since(self.created_at) > UNFOCUSED_GRACE,
        }
    }

    /// How long until the window starts acting on input, at `now`.
    ///
    /// `None` once it already does. This is what an event loop asks for so
    /// that it can wake at the instant the guard opens rather than at
    /// whatever repaint happens to come along next. That matters because the
    /// window says out loud that it is waiting — see
    /// [`crate::prompt_ui::GUARD_NOTICE`] — and a sentence that outlived the
    /// wait would be over buttons that had started working, which is worse
    /// than not saying it at all.
    ///
    /// A millisecond past the boundary rather than on it, because the
    /// boundary belongs to the closed side: a frame drawn at exactly the
    /// guard's length would find [`Guard::is_open`] still false and ask to be
    /// woken again for nothing.
    pub fn opens_in(&self, now: Instant) -> Option<Duration> {
        if self.is_open(now) {
            return None;
        }
        let (from, wait) = match self.armed_at {
            Some(armed) => (armed, GUARD),
            None => (self.created_at, UNFOCUSED_GRACE),
        };
        Some(wait.saturating_sub(now.duration_since(from)) + Duration::from_millis(1))
    }

    /// Whether the guard currently believes the window holds focus.
    ///
    /// For reconciling with what the window actually is; a focus change is
    /// only acted on when it is a change, so that a compositor repeating
    /// itself every frame cannot restart the clock every frame and leave the
    /// window shut for as long as it is looked at.
    fn believes_focused(&self) -> bool {
        self.armed_at.is_some()
    }

    /// How many events the guard is holding to deliver later.
    ///
    /// Always zero, and that is the point. A guard that buffered would turn
    /// the burst you typed at another window into a verdict 750 ms later,
    /// which is the accident it exists to prevent. This is here so a test can
    /// assert the absence of the buffer, and so that anyone tempted to add
    /// one has to delete a documented promise first.
    pub fn pending_count(&self) -> usize {
        0
    }

    /// Decide what one event means. The only path from input to action.
    ///
    /// `modifiers` is the state to judge the chord by; the caller passes the
    /// event's own modifiers for a key press, which is the same source egui
    /// matches its own shortcuts against. `keyboard` is what the window has
    /// on it -- see [`Keyboard`] -- which is the only thing about the phase
    /// this module is told.
    pub fn classify(
        &self,
        event: &egui::Event,
        modifiers: Modifiers,
        keyboard: Keyboard,
        now: Instant,
    ) -> Action {
        let open = self.is_open(now);
        let (key, repeat) = match event {
            // Key repeats included: a held-down key is exactly the thing this
            // guard exists to ignore.
            egui::Event::Key { key, pressed: true, repeat, .. } => (Some(*key), *repeat),
            _ => (None, false),
        };
        match key {
            // Never a passthrough, open or closed. If Enter reached a widget,
            // egui would activate whatever holds focus with it, and the guard
            // would be advice rather than a rule.
            //
            // An approval is not even built for a window that is past asking
            // for one. `PromptApp::act` refuses it there as well and
            // `PromptState::decide` refuses it again behind that, so this is
            // the outermost of three locks on one door rather than the only
            // one; it is here because an `Action` that cannot be carried out
            // is a thing for a later reader to wonder about.
            Some(Key::Enter) if !open => Action::Ignored,
            // Shift+Enter breaks a line in most editors a person types into,
            // so where this window has a multiline editor holding the
            // keyboard it does that and does not send. The other two send
            // chords still send from there. See `APPROVE_CHORD_COMPOSING`.
            Some(Key::Enter) if keyboard == Keyboard::Composing && shift_alone(modifiers) => {
                Action::Passthrough
            }
            // The left hand's approval, which is two presses: the first does
            // nothing here and is remembered by `Guard::judge`, and this
            // decides only on the second. A repeat is the first press still
            // held, so it is never the second. On the guard's clock like the
            // rest: `Alt+A` twice is as much a decision as `Ctrl+Enter`.
            Some(Key::A) if self.left_hand == LeftHand::AltATwice && alt_alone(modifiers) => {
                match (open, keyboard) {
                    (true, Keyboard::Asking | Keyboard::Composing | Keyboard::Reading)
                        if !repeat && self.pressed_alt_a_once(now) =>
                    {
                        Action::Approve
                    }
                    _ => Action::Ignored,
                }
            }
            // macOS's, which is one press. A repeat is that press still held,
            // so it decides nothing more: the verdict is spent on the first.
            Some(Key::A) if self.left_hand == LeftHand::CmdShiftA && control_shift(modifiers) => {
                match (open, keyboard) {
                    (true, Keyboard::Asking | Keyboard::Composing | Keyboard::Reading)
                        if !repeat =>
                    {
                        Action::Approve
                    }
                    _ => Action::Ignored,
                }
            }
            // Every other approval, whichever key carries it. Judged after
            // the shut-guard arm above for Enter, and with its own shut check
            // for anything a later chord adds.
            Some(key) if approves(key, modifiers) => match (open, keyboard) {
                (false, _) => Action::Ignored,
                (true, Keyboard::Asking | Keyboard::Composing | Keyboard::Reading) => {
                    Action::Approve
                }
                (true, Keyboard::Watching) => Action::Ignored,
            },
            // The exemption, and the only one. A bare Enter reaches a
            // multiline editor that holds the keyboard, because there it
            // types a character rather than activating anything. Everywhere
            // else it stays the guard's own key.
            Some(Key::Enter) => match keyboard == Keyboard::Composing && modifiers.is_none() {
                true => Action::Passthrough,
                false => Action::Ignored,
            },
            Some(Key::Escape) => {
                if open && modifiers.is_none() {
                    Action::Deny
                } else {
                    Action::Ignored
                }
            }
            // Paging, on a window that is asking and has nobody's cursor in
            // it. Judged before the watching arm below, which gives Space its
            // other meaning -- the two never meet, because a window is either
            // asking or watching and [`Keyboard`] is how this module is told
            // which.
            //
            // On the guard's clock like everything else, although it decides
            // nothing: a burst that arrives as the window opens must not
            // scroll the output the reader is about to be shown past the part
            // they were meant to see first.
            Some(Key::Space) if keyboard == Keyboard::Reading => {
                match (open, modifiers.shift, modifiers.ctrl || modifiers.alt || modifiers.command)
                {
                    (true, false, false) => Action::Scroll(Page::Down),
                    (true, true, false) => Action::Scroll(Page::Up),
                    // Anything else held is somebody part-way through a chord
                    // this window does not have, on the same exactness the
                    // rest of the module keeps.
                    _ => Action::Ignored,
                }
            }
            // A window with nothing to type into. Judged before the box
            // chords, because Alt+C is on both lists and this is the phase
            // where it means the other one — see [`COPY_CHORD`]. Every key
            // here is on the same clock as everything else: these three
            // decide nothing and none of them can be regretted, so the guard
            // is not what makes them safe, but an exemption would be a second
            // door in a module whose whole claim is that there is one.
            Some(key) if keyboard == Keyboard::Watching => {
                match (open, watching(key, modifiers)) {
                    (true, Some(action)) => action,
                    (true, None) => Action::Passthrough,
                    (false, _) => Action::Ignored,
                }
            }
            // The two boxes. Judged on the same clock as the two verdicts and
            // by the same kind of exact chord match — see [`toggle_chord`] for
            // why a control that decides nothing still waits the full guard.
            Some(key) if toggle_chord(key, modifiers).is_some() => {
                match (open, toggle_chord(key, modifiers)) {
                    (true, Some(toggle)) => Action::Toggle(toggle),
                    _ => Action::Ignored,
                }
            }
            // Everything else — other keys, and every pointer event, which is
            // in flight in just the same way when someone is double-clicking
            // in another window.
            _ => {
                if open {
                    Action::Passthrough
                } else {
                    Action::Ignored
                }
            }
        }
    }

    /// [`Guard::classify`], and what the event does to a first `Alt+A`.
    ///
    /// The one chord that is two presses needs the first remembered, and
    /// this is where that happens, so `classify` stays a question about one
    /// event. A first press counts only where the second could approve:
    /// with the guard open, on a window that is asking. Any other key
    /// forgets it, and so does the approval it makes. A repeat of the first
    /// press leaves it as it was.
    pub fn judge(
        &mut self,
        event: &egui::Event,
        modifiers: Modifiers,
        keyboard: Keyboard,
        now: Instant,
    ) -> Action {
        let action = self.classify(event, modifiers, keyboard, now);
        if let egui::Event::Key { key, pressed: true, repeat, .. } = event {
            let alt_a =
                self.left_hand == LeftHand::AltATwice && *key == Key::A && alt_alone(modifiers);
            let counts = self.is_open(now) && keyboard != Keyboard::Watching;
            match (alt_a, *repeat) {
                (true, true) => {}
                (true, false) if counts && action == Action::Ignored => {
                    self.alt_a_at = Some(now);
                }
                _ => self.alt_a_at = None,
            }
        }
        action
    }

    /// Whether `Alt+A` has been pressed once, recently enough that the next
    /// press is the second. See [`TWICE_WITHIN`].
    fn pressed_alt_a_once(&self, now: Instant) -> bool {
        self.alt_a_at.is_some_and(|at| now.duration_since(at) < TWICE_WITHIN)
    }
}

/// Shift and nothing else.
fn shift_alone(m: Modifiers) -> bool {
    m.shift && !m.alt && !(m.ctrl || m.command || m.mac_cmd)
}

/// Alt and nothing else: the modifier the left hand's approval is pressed
/// with, twice. `Shift+A` is a capital letter typed into the note field this
/// window has on it, so Shift is refused, and so is the old `Alt+Shift+A`.
///
/// Control is refused rather than ignored, so the older `Ctrl+Alt+A` does
/// nothing either. On X11 and Wayland AltGr is a level shift that arrives as
/// `AltGraph`, off the `Alt` modifier entirely, so no layout types a letter
/// with it; on Windows, where AltGr is Ctrl+Alt, the Control it carries
/// refuses it. macOS is the exception, and is said at [`APPROVE_CHORD`].
fn alt_alone(m: Modifiers) -> bool {
    m.alt && !m.shift && !(m.ctrl || m.command || m.mac_cmd)
}

/// Command and Shift and nothing else: macOS's approval. Command in the
/// guard's sense, which is Control too. See [`approves`] for why the three
/// spellings are one modifier, and [`APPROVE_CHORD`] for the chord.
fn control_shift(m: Modifiers) -> bool {
    m.shift && !m.alt && (m.ctrl || m.command || m.mac_cmd)
}

/// Is this one of the two deliberate Enter chords that approve?
///
/// Control *or* Shift, and in each case nothing else. Exact, not a
/// contains-check: `Ctrl+Shift+Enter` and `Ctrl+Alt+Enter` are not approvals,
/// because "either of two chords" is a list of two and not a licence to hold
/// whatever else is under the hand.
///
/// # Why Shift as well
///
/// Ctrl+Enter was the whole rule and is the better chord on paper; Shift is
/// the one a right hand reaches without leaving the arrow keys, on more
/// keyboards, and the person answering these windows is usually holding
/// something else. Two chords for one meaning is a cost — it is one more
/// thing the label has to say, and one more combination in flight that can
/// land here — and it is paid because approving with one hand is the ordinary
/// case and refusing to support it sends people to the mouse.
///
/// Shift+Enter is a more *reachable* chord than Ctrl+Enter and therefore a
/// more *likely* one to be mid-flight when this window appears: it is how
/// half the chat clients on the machine start a new line. Nothing in this
/// function guards against that and nothing in it should. What does is the
/// clock above it — [`GUARD`] from the instant the window could receive
/// input — which does not care which chord was in the air.
///
/// `ctrl`, `command` and `mac_cmd` are three spellings of one modifier and
/// not three modifiers — a Linux backend sets `ctrl` and `command` together
/// for a single key — so any of them counts as Control being held, and the
/// exactness that matters is that nothing else is.
///
/// The third chord, `Alt+A` twice or macOS's `Cmd+Shift+A`, differs by
/// platform, so it is judged in [`Guard::classify`] and not here.
fn approves(key: Key, m: Modifiers) -> bool {
    let control = m.ctrl || m.command || m.mac_cmd;
    match key {
        Key::Enter => (control && !m.alt && !m.shift) || (m.shift && !m.alt && !control),
        _ => false,
    }
}

/// Which way a screenful of output moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// Further into the output.
    Down,
    /// Back towards the start.
    Up,
}

/// Which box, if any, this key and these modifiers flip.
///
/// Alt held, and nothing else: the same exactness [`approves`] applies,
/// for the same reason. `Ctrl+Alt+S` is a compositor's chord on half the
/// desktops there are and `Alt+Shift+S` is somebody part-way through a
/// different one, and a window that took both would be a window that acts on
/// chords aimed elsewhere.
///
/// # Why a control that decides nothing still waits the whole guard
///
/// It is tempting to let a box be flipped sooner than a command may be run:
/// a tick is visible, it is one click to undo, and nothing happens because of
/// it until a verdict is given afterwards. That argument is about the box.
/// What these two chords write is not the box — it is `prefs.toml`, which
/// outlives this window and is read by every window after it. The undo for
/// the box is on screen; the undo for the file is a checkbox in a request
/// that has not been made yet, which nobody knows to look for. So the burst
/// of keystrokes that arrives as the window appears — the one thing this
/// module exists to stop — must not reach these either, and they wait exactly
/// as long as Approve does, on both clocks.
///
/// The leniency a toggle does get is at the other end, and it is the state
/// machine's rather than the guard's: [`crate::prompt_ui::PromptState::decide`]
/// spends a window's one and only verdict, so a doubled Approve has to be
/// made harmless. A doubled toggle is its own undo. Nothing here needs the
/// "once, not maybe" machinery, and nothing here is a decision that outruns
/// the person who made it.
fn toggle_chord(key: Key, m: Modifiers) -> Option<Toggle> {
    let control = m.ctrl || m.command || m.mac_cmd;
    if !m.alt || m.shift || control {
        return None;
    }
    match key {
        Key::S => Some(Toggle::Stream),
        Key::C => Some(Toggle::Close),
        Key::R => Some(Toggle::Review),
        // The review screen's box over the output. The approval screen has
        // no output and draws no box for it, and takes the chord as nothing.
        Key::W => Some(Toggle::Wrap),
        _ => None,
    }
}

/// What this key and these modifiers mean to a window that is only being
/// watched.
///
/// `None` is "not one of ours", which a widget then gets: a lingering window
/// has a scroll area in it, and the keys that move it are the reader's.
///
/// Bare, and exactly bare. `Ctrl+E` is a shell's line editor and `Alt+O` is
/// halfway into somebody's window-manager chord; neither is a person asking
/// to keep this window, and a phase that took a letter under any modifier at
/// all would be the loose matching [`approves`] refuses for the same
/// reason. The copy chord is exact in the other direction: Alt and nothing
/// else, like the two it shares its keys with.
fn watching(key: Key, m: Modifiers) -> Option<Action> {
    let control = m.ctrl || m.command || m.mac_cmd;
    match key {
        Key::E | Key::O | Key::Space if m.is_none() => Some(Action::Keep),
        Key::C if m.alt && !m.shift && !control => Some(Action::Copy),
        Key::W if m.alt && !m.shift && !control => Some(Action::Toggle(Toggle::Wrap)),
        // The review box, which a streamed run keeps on screen while it runs.
        // The window ignores it once the run has ended.
        Key::R if m.alt && !m.shift && !control => Some(Action::Toggle(Toggle::Review)),
        _ => None,
    }
}

/// Run every event of this frame past the guard, and leave in egui's queue
/// only what a widget may see.
///
/// The events are taken, not read. An event the guard has judged is gone from
/// the frame, so nothing can act on it afterwards and a second pass over the
/// same frame cannot judge it twice.
///
/// Returns the decisions, in the order they were made.
///
/// `keyboard` is the caller's answer to the one question this module cannot
/// ask for itself: whether the window it is drawing has a text field on it.
/// See [`Keyboard`].
pub fn intercept(
    guard: &mut Guard,
    ctx: &egui::Context,
    keyboard: Keyboard,
    now: Instant,
) -> Vec<Action> {
    // What the window actually is, rather than only what it was told. This
    // is how a window the compositor never focuses learns that it is
    // unfocused at all — and so gets the longer grace rather than the short
    // guard — and it is what heals a focus event that never arrived. Acted
    // on only when it is a change, because a compositor repeating itself
    // every frame must not restart the clock every frame.
    match ctx.input(|i| i.viewport().focused) {
        Some(true) if !guard.believes_focused() => guard.focus_gained(now),
        Some(false) if guard.believes_focused() => guard.focus_lost(now),
        _ => {}
    }

    let (events, frame_modifiers) =
        ctx.input_mut(|i| (std::mem::take(&mut i.events), i.modifiers));

    let mut actions = Vec::new();
    let mut kept = Vec::with_capacity(events.len());
    for event in events {
        // Focus first, so the event that restarts the clock does so before
        // the guard judges the keys that arrived with it. Kept, because it is
        // egui's news as much as ours.
        if let egui::Event::WindowFocused(focused) = event {
            if focused {
                guard.focus_gained(now);
            } else {
                guard.focus_lost(now);
            }
            kept.push(event);
            continue;
        }
        let modifiers = match &event {
            egui::Event::Key { modifiers, .. } => *modifiers,
            _ => frame_modifiers,
        };
        match guard.judge(&event, modifiers, keyboard, now) {
            Action::Passthrough => kept.push(event),
            Action::Ignored => {}
            decided => actions.push(decided),
        }
    }
    ctx.input_mut(|i| i.events = kept);
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt_w_wraps_where_there_is_output_to_wrap() {
        assert_eq!(watching(Key::W, Modifiers::ALT), Some(Action::Toggle(Toggle::Wrap)));
        assert_eq!(watching(Key::W, Modifiers::NONE), None, "a bare W is not ours");
        // A window that is asking about output has a box for it; one asking
        // about a command takes the chord and does nothing with it.
        assert_eq!(toggle_chord(Key::W, Modifiers::ALT), Some(Toggle::Wrap));
        assert_eq!(toggle_chord(Key::W, Modifiers::NONE), None, "a bare W is a letter");
    }

    /// A clock the test drives by hand, so nothing here sleeps.
    struct Clock(Instant);

    impl Clock {
        fn new() -> Clock {
            Clock(Instant::now())
        }

        fn at(&self, ms: u64) -> Instant {
            self.0 + Duration::from_millis(ms)
        }
    }

    /// [`Guard::classify`] on a window that is still asking, which is what
    /// most of the claims here are about: the one with the note field on it.
    /// The window that is only being watched has a section of its own.
    fn asking(guard: &Guard, event: &egui::Event, m: Modifiers, now: Instant) -> Action {
        guard.classify(event, m, Keyboard::Asking, now)
    }

    /// The same, on a window that is only being watched: the command has run,
    /// and the note field went with the question.
    fn watched(guard: &Guard, event: &egui::Event, m: Modifiers, now: Instant) -> Action {
        guard.classify(event, m, Keyboard::Watching, now)
    }

    /// The same, with a multiline editor holding the keyboard.
    fn composing(guard: &Guard, event: &egui::Event, m: Modifiers, now: Instant) -> Action {
        guard.classify(event, m, Keyboard::Composing, now)
    }

    fn press(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }
    }

    #[test]
    fn a_bare_enter_types_a_newline_in_an_editor_and_nowhere_else() {
        // The report: Enter added no line while editing the text a review
        // will send. It could not -- Enter is this module's own key
        // everywhere, because a key that reached a widget would activate
        // whatever holds focus and make the guard advice rather than a rule.
        // A text editor is the one widget where that is not what Enter does.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(2_000);
        let enter = press(Key::Enter, Modifiers::NONE);

        assert_eq!(composing(&guard, &enter, Modifiers::NONE, now), Action::Passthrough);
        // And nowhere else: the same key on the same window, with the
        // keyboard anywhere but in an editor, is still taken.
        assert_eq!(asking(&guard, &enter, Modifiers::NONE, now), Action::Ignored);
        assert_eq!(watched(&guard, &enter, Modifiers::NONE, now), Action::Ignored);
    }

    #[test]
    fn an_editor_does_not_swallow_the_chord_that_sends() {
        // A reader who has learned that Ctrl+Enter sends must not find it
        // typing a newline because their cursor was in a field.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(2_000);
        let chord = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(composing(&guard, &chord, Modifiers::CTRL, now), Action::Approve);
    }

    #[test]
    fn shift_enter_breaks_a_line_in_an_editor_and_sends_everywhere_else() {
        // The report: Shift+Enter sent the output from the middle of an edit,
        // where it is how a line is broken in most editors a person types
        // into. It still sends from anywhere else on the window.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(2_000);
        let chord = press(Key::Enter, Modifiers::SHIFT);
        assert_eq!(composing(&guard, &chord, Modifiers::SHIFT, now), Action::Passthrough);
        assert_eq!(asking(&guard, &chord, Modifiers::SHIFT, now), Action::Approve);
        // And the guard still holds it while shut, as it holds a bare Enter.
        assert_eq!(composing(&guard, &chord, Modifiers::SHIFT, clock.at(10)), Action::Ignored);
        // Shift with anything else is not a line break.
        let both = Modifiers { shift: true, alt: true, ..Modifiers::NONE };
        assert_ne!(composing(&guard, &press(Key::Enter, both), both, now), Action::Passthrough);
        assert!(!APPROVE_CHORD_COMPOSING.contains("Shift+Enter"));
        assert!(APPROVE_CHORD.contains("Shift+Enter"));
    }

    /// A key pressed again by a finger that never let go.
    fn held(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key { key, physical_key: None, pressed: true, repeat: true, modifiers }
    }

    #[test]
    fn alt_a_approves_on_the_second_press_and_only_then() {
        let clock = Clock::new();
        let alt_a = press(Key::A, Modifiers::ALT);
        let judge = |guard: &mut Guard, event: &egui::Event, ms: u64| {
            guard.judge(event, Modifiers::ALT, Keyboard::Asking, clock.at(ms))
        };

        // Twice within the second: the first does nothing, the second
        // approves, and from the review editor as well.
        let mut guard = Guard::new(clock.at(0));
        assert_eq!(judge(&mut guard, &alt_a, 2_000), Action::Ignored);
        assert_eq!(judge(&mut guard, &alt_a, 2_999), Action::Approve);
        let mut guard = Guard::new(clock.at(0));
        for (ms, then) in [(2_000, Action::Ignored), (2_300, Action::Approve)] {
            let now = clock.at(ms);
            assert_eq!(guard.judge(&alt_a, Modifiers::ALT, Keyboard::Composing, now), then);
        }

        // Too slow, and a second exactly is too slow: the late press is a
        // first one again, and a third straight after it is its second.
        let mut guard = Guard::new(clock.at(0));
        assert_eq!(judge(&mut guard, &alt_a, 2_000), Action::Ignored);
        assert_eq!(judge(&mut guard, &alt_a, 3_000), Action::Ignored);
        assert_eq!(judge(&mut guard, &alt_a, 3_200), Action::Approve);

        // Another key between the two forgets the first: the slip one key
        // over, corrected to the box it was aiming for.
        let mut guard = Guard::new(clock.at(0));
        assert_eq!(judge(&mut guard, &alt_a, 2_000), Action::Ignored);
        let alt_s = press(Key::S, Modifiers::ALT);
        assert_eq!(judge(&mut guard, &alt_s, 2_100), Action::Toggle(Toggle::Stream));
        assert_eq!(judge(&mut guard, &alt_a, 2_200), Action::Ignored);

        // Held down: one press however long it repeats, and the first press
        // is still the first after it.
        let mut guard = Guard::new(clock.at(0));
        assert_eq!(judge(&mut guard, &alt_a, 2_000), Action::Ignored);
        for ms in [2_030, 2_060, 2_090] {
            assert_eq!(judge(&mut guard, &held(Key::A, Modifiers::ALT), ms), Action::Ignored);
        }
        assert_eq!(judge(&mut guard, &alt_a, 2_400), Action::Approve);

        // A first press while the guard is shut is a key in flight, and
        // does not count.
        let mut guard = Guard::new(clock.at(0));
        assert_eq!(judge(&mut guard, &alt_a, 700), Action::Ignored);
        assert_eq!(judge(&mut guard, &alt_a, 800), Action::Ignored);
        assert_eq!(judge(&mut guard, &alt_a, 900), Action::Approve);

        // Losing focus between the two forgets the first.
        let mut guard = Guard::new(clock.at(0));
        assert_eq!(judge(&mut guard, &alt_a, 2_000), Action::Ignored);
        guard.focus_lost(clock.at(2_100));
        guard.focus_gained(clock.at(2_200));
        assert_eq!(judge(&mut guard, &alt_a, 3_000), Action::Ignored);

        // A window that is only being watched has no question to approve.
        let mut guard = Guard::new(clock.at(0));
        for ms in [2_000, 2_100] {
            let watching = guard.judge(&alt_a, Modifiers::ALT, Keyboard::Watching, clock.at(ms));
            assert_eq!(watching, Action::Ignored);
        }

        // The chord it replaced, and the one before that, do nothing at all.
        let alt_shift = Modifiers { alt: true, shift: true, ..Modifiers::NONE };
        let ctrl_alt = Modifiers { ctrl: true, alt: true, ..Modifiers::NONE };
        for m in [alt_shift, ctrl_alt] {
            let mut guard = Guard::new(clock.at(0));
            for ms in [2_000, 2_100] {
                let pressed = guard.judge(&press(Key::A, m), m, Keyboard::Asking, clock.at(ms));
                assert_ne!(pressed, Action::Approve, "{m:?}");
            }
        }
    }

    #[test]
    fn an_editor_gets_no_exemption_from_the_guard_itself() {
        // The burst that arrives as a window opens is the thing this module
        // exists to stop, and a window that happened to open with a field
        // focused must not be the one that lets it in.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let inside = clock.at(100);
        let enter = press(Key::Enter, Modifiers::NONE);
        assert_eq!(composing(&guard, &enter, Modifiers::NONE, inside), Action::Ignored);
    }

    #[test]
    fn input_is_inert_before_the_guard_expires() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(749)), Action::Ignored);
    }

    #[test]
    fn a_second_question_shuts_the_guard_again_on_both_clocks() {
        let clock = Clock::new();
        let enter = press(Key::Enter, Modifiers::CTRL);

        // Focused: open long ago, shut again for the guard from the moment
        // the question changed.
        let mut focused = Guard::new(clock.at(0));
        assert_eq!(asking(&focused, &enter, Modifiers::CTRL, clock.at(60_000)), Action::Approve);
        focused.question_changed(clock.at(60_000));
        assert_eq!(asking(&focused, &enter, Modifiers::CTRL, clock.at(60_749)), Action::Ignored);
        assert_eq!(asking(&focused, &enter, Modifiers::CTRL, clock.at(60_751)), Action::Approve);

        // Unfocused: the grace counts from the change, not from a creation
        // whose grace was spent a minute ago.
        let mut unfocused = Guard::new(clock.at(0));
        unfocused.focus_lost(clock.at(1));
        unfocused.question_changed(clock.at(60_000));
        assert_eq!(asking(&unfocused, &enter, Modifiers::CTRL, clock.at(62_999)), Action::Ignored);
        assert_eq!(asking(&unfocused, &enter, Modifiers::CTRL, clock.at(63_001)), Action::Approve);
    }

    #[test]
    fn input_is_accepted_after_the_guard_expires() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(751)), Action::Approve);
    }

    #[test]
    fn a_burst_during_the_guard_is_ignored_and_never_arrives_late() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let event = press(Key::Enter, Modifiers::CTRL);
        for _ in 0..20 {
            assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(100)), Action::Ignored);
        }
        assert_eq!(guard.pending_count(), 0);
    }

    #[test]
    fn the_guard_restarts_when_focus_is_regained() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        guard.focus_lost(clock.at(1000));
        guard.focus_gained(clock.at(2000));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(2100)), Action::Ignored);
    }

    #[test]
    fn plain_enter_never_activates_approve_even_after_the_guard() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let plain = press(Key::Enter, Modifiers::NONE);
        assert_eq!(asking(&guard, &plain, Modifiers::NONE, clock.at(5000)), Action::Ignored);
        let chord = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &chord, Modifiers::CTRL, clock.at(5000)), Action::Approve);
    }

    #[test]
    fn escape_during_the_guard_does_not_deny() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let event = press(Key::Escape, Modifiers::NONE);
        assert_eq!(asking(&guard, &event, Modifiers::NONE, clock.at(100)), Action::Ignored);
    }

    #[test]
    fn escape_after_the_guard_denies() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let event = press(Key::Escape, Modifiers::NONE);
        assert_eq!(asking(&guard, &event, Modifiers::NONE, clock.at(800)), Action::Deny);
    }

    // ---- the two ways a focus rule fails --------------------------------

    #[test]
    fn focus_returning_opens_the_window_again_rather_than_shutting_it_forever() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        guard.focus_lost(clock.at(1000));
        guard.focus_gained(clock.at(2000));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(2800)), Action::Approve);
    }

    #[test]
    fn a_window_the_compositor_never_focuses_waits_longer_but_not_forever() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        // The compositor's answer to "am I taking the keyboard": no.
        guard.focus_lost(clock.at(0));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(2900)), Action::Ignored);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(3100)), Action::Approve);
    }

    #[test]
    fn a_window_that_is_given_focus_waits_the_ordinary_guard_from_that_moment() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        guard.focus_gained(clock.at(1000));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(1500)), Action::Ignored);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(1800)), Action::Approve);
    }

    #[test]
    fn losing_focus_is_governed_by_the_grace_period_not_by_a_fresh_short_guard() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        guard.focus_lost(clock.at(1000));
        let event = press(Key::Enter, Modifiers::CTRL);
        // 750 ms after the loss, and still shut: the loss started nothing.
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(1800)), Action::Ignored);
        // And still shut right up to the grace, which runs from creation.
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(2900)), Action::Ignored);
    }

    #[test]
    fn the_moment_the_guard_expires_still_belongs_to_the_closed_side() {
        let clock = Clock::new();
        let mut shut = Guard::new(clock.at(0));
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&shut, &event, Modifiers::CTRL, clock.at(750)), Action::Ignored);
        shut.focus_lost(clock.at(0));
        assert_eq!(asking(&shut, &event, Modifiers::CTRL, clock.at(3000)), Action::Ignored);
    }

    #[test]
    fn the_window_is_told_to_come_back_at_the_moment_the_guard_opens() {
        // The window draws a sentence over the dead buttons for exactly as
        // long as they are dead, and nothing else wakes the event loop sooner
        // than a second. So the answer has to land on the open side of the
        // boundary the test above pins to the closed one: a wake-up at
        // exactly the guard's length would find the guard still shut and buy
        // nothing.
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        for at in [clock.at(0), clock.at(400)] {
            let wait = guard.opens_in(at).expect("a shut guard says when it opens");
            // A millisecond past the guard at the very most: the wake-up is
            // for the frame that stops saying this, not a nap of its own.
            assert!(wait <= GUARD + Duration::from_millis(1), "{wait:?} outlasts the guard");
            assert!(guard.is_open(at + wait), "the window came back to a guard still shut");
        }
        assert_eq!(guard.opens_in(clock.at(751)), None, "an open guard asked to be woken");

        // The unfocused window waits on the other clock, and is told so.
        guard.focus_lost(clock.at(0));
        let wait = guard.opens_in(clock.at(0)).expect("an unfocused window opens too");
        assert!(wait > GUARD, "the long grace was measured as the short guard: {wait:?}");
        assert!(guard.is_open(clock.at(0) + wait));
    }

    // ---- exactly one way to say each thing -------------------------------

    /// Every combination of the modifier keys egui models.
    ///
    /// Built by naming each field, so a modifier added to egui breaks this
    /// build rather than quietly slipping past an untested case.
    fn every_modifier_combination() -> Vec<Modifiers> {
        (0..32u8)
            .map(|bits| Modifiers {
                alt: bits & 1 != 0,
                ctrl: bits & 2 != 0,
                shift: bits & 4 != 0,
                mac_cmd: bits & 8 != 0,
                command: bits & 16 != 0,
            })
            .collect()
    }

    #[test]
    fn enter_approves_under_control_or_under_shift_and_under_nothing_else() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);

        let approving: Vec<Modifiers> = every_modifier_combination()
            .into_iter()
            .filter(|m| asking(&guard, &press(Key::Enter, *m), *m, now) == Action::Approve)
            .collect();

        assert!(!approving.is_empty(), "there is no way to approve at all");
        for m in &approving {
            let control = m.ctrl || m.command || m.mac_cmd;
            assert!(control || m.shift, "{m:?} approved holding neither Control nor Shift");
            assert!(!m.alt, "{m:?} approved with Alt held");
            assert!(!(control && m.shift), "{m:?} approved holding both halves of two chords");
        }

        // Control has three spellings and a backend may send any of them; all
        // three are Control alone, and all three must work. Shift has one.
        for m in [Modifiers::CTRL, Modifiers::COMMAND, Modifiers::MAC_CMD, Modifiers::SHIFT] {
            assert!(approving.contains(&m), "{m:?} is one chord held alone and did not approve");
        }

        // The near misses, spelled out so the intent survives a rewrite.
        // Ctrl+Shift is the one two chords make tempting and is still inert:
        // two halves of two different chords are not a third chord.
        for m in [
            Modifiers::NONE,
            Modifiers::ALT,
            Modifiers::CTRL | Modifiers::SHIFT,
            Modifiers::CTRL | Modifiers::ALT,
            Modifiers::SHIFT | Modifiers::ALT,
        ] {
            assert_eq!(
                asking(&guard, &press(Key::Enter, m), m, now),
                Action::Ignored,
                "Enter with {m:?}"
            );
        }
    }

    // ---- the two boxes ---------------------------------------------------

    #[test]
    fn the_box_chords_are_inert_for_exactly_as_long_as_a_verdict_is() {
        // The whole of the leniency question, asserted rather than argued:
        // what these write persists, so the burst that cannot approve cannot
        // tick either — on the short clock and on the long one.
        let clock = Clock::new();
        for (key, toggle) in [(Key::S, Toggle::Stream), (Key::C, Toggle::Close)] {
            let event = press(key, Modifiers::ALT);
            let focused = Guard::new(clock.at(0));
            assert_eq!(asking(&focused, &event, Modifiers::ALT, clock.at(749)), Action::Ignored);
            assert_eq!(
                asking(&focused, &event, Modifiers::ALT, clock.at(751)),
                Action::Toggle(toggle)
            );

            let mut unfocused = Guard::new(clock.at(0));
            unfocused.focus_lost(clock.at(0));
            assert_eq!(
                asking(&unfocused, &event, Modifiers::ALT, clock.at(2900)),
                Action::Ignored,
                "a window nobody is looking at ticked a box that outlives it"
            );
            assert_eq!(
                asking(&unfocused, &event, Modifiers::ALT, clock.at(3100)),
                Action::Toggle(toggle)
            );
        }
    }

    #[test]
    fn the_letters_the_chords_are_built_from_are_still_letters() {
        // The note field has the text focus. A window in which `s` means
        // something other than the letter `s` is a window that eats what you
        // type into it, which is why these are chords at all.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        for key in [Key::S, Key::C] {
            let bare = press(key, Modifiers::NONE);
            assert_eq!(asking(&guard, &bare, Modifiers::NONE, now), Action::Passthrough);
            let shifted = press(key, Modifiers::SHIFT);
            assert_eq!(asking(&guard, &shifted, Modifiers::SHIFT, now), Action::Passthrough);
        }
        // And the text itself, which is a different event and never the
        // guard's business at all.
        let typed = egui::Event::Text("sc".to_string());
        assert_eq!(asking(&guard, &typed, Modifiers::NONE, now), Action::Passthrough);
    }

    #[test]
    fn only_alt_and_the_letter_flips_a_box() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        for m in [
            Modifiers::CTRL | Modifiers::ALT,
            Modifiers::SHIFT | Modifiers::ALT,
            Modifiers::COMMAND | Modifiers::ALT,
            Modifiers::MAC_CMD | Modifiers::ALT,
            Modifiers::CTRL,
            Modifiers::NONE,
        ] {
            for key in [Key::S, Key::C] {
                assert_eq!(
                    asking(&guard, &press(key, m), m, now),
                    Action::Passthrough,
                    "{key:?} with {m:?} flipped a box",
                );
            }
        }
    }

    #[test]
    fn a_box_chord_is_never_left_in_the_frame_for_a_widget() {
        // It is acted on, so it is gone; the same rule Enter and Escape keep.
        // A chord that both ticked a box and reached a widget would be one
        // keypress doing two things.
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let events = vec![press(Key::S, Modifiers::ALT), press(Key::C, Modifiers::ALT)];
        let (actions, left, _) = one_frame(&mut guard, clock.at(5000), events);
        assert_eq!(actions, vec![Action::Toggle(Toggle::Stream), Action::Toggle(Toggle::Close)]);
        assert!(left.is_empty(), "{left:?}");
    }

    /// The chords a label names, read the way a user reads it.
    ///
    /// A parser and not a table on purpose: what has to be checked is the
    /// string that reaches the screen, so a label that grew a modifier, lost
    /// one, or started naming a key this window does not act on fails here
    /// rather than becoming a promise nothing keeps. `Ctrl` is Control in the
    /// one spelling the label uses; the three spellings the backends send are
    /// the rule's business and are covered below.
    ///
    /// A label is one chord per line, so this returns one key, modifiers and
    /// press count per line: a label naming one chord gives a list of one,
    /// and the same rule covers every kind of label. A line ending in
    /// " twice" is that chord pressed twice.
    ///
    /// The lines may name different keys. They could not once — Approve's two
    /// were both Enter, and this asserted it — and the assertion went when a
    /// third chord on a different key was added. What it was protecting is
    /// protected better by the caller, which checks every line against the
    /// rule with the key that line names.
    fn named(label: &str) -> Vec<(Key, Modifiers, usize)> {
        let mut chords = Vec::new();
        for line in label.lines() {
            let (line, presses) = match line.strip_suffix(" twice") {
                Some(chord) => (chord, 2),
                None => (line, 1),
            };
            let mut wanted = Modifiers::NONE;
            let mut key = None;
            let mut parts = line.split('+').peekable();
            while let Some(part) = parts.next() {
                if parts.peek().is_none() {
                    key = Some(match part {
                        "Enter" => Key::Enter,
                        "Esc" => Key::Escape,
                        "A" => Key::A,
                        "S" => Key::S,
                        "C" => Key::C,
                        "R" => Key::R,
                        other => panic!("{label:?} names a key this test cannot read: {other:?}"),
                    });
                    break;
                }
                match part {
                    // One modifier with two names: see `approves`.
                    "Ctrl" | "Cmd" => wanted.ctrl = true,
                    "Shift" => wanted.shift = true,
                    "Alt" => wanted.alt = true,
                    other => {
                        panic!("{label:?} names a modifier this test cannot read: {other:?}")
                    }
                }
            }
            chords.push((key.expect("a label names a key"), wanted, presses));
        }
        chords
    }

    #[test]
    fn the_buttons_name_exactly_the_chords_the_guard_takes() {
        // The labels and the rule, held together. A user who reads
        // "Ctrl+Enter" and "Shift+Enter" off the button expects each of them
        // to approve and expects nothing else to — so every one of the
        // modifier combinations the label does not name has to be refused,
        // including Ctrl+Shift+Enter, which is deliberately inert and which a
        // looser label would be quietly promising.
        //
        // The two box chords are held to the same rule, because they are
        // written down in the same way — on the control they flip — and a
        // hint that named a chord the guard refuses would be no better there
        // than it is on Approve.
        //
        // A chord the label says is pressed twice has to decide on the
        // second press and not the first, and every combination the label
        // does not name is pressed twice as well, so that pressing it again
        // is not a way in either.
        //
        // Both platforms' Approve labels, each against its own rule, so the
        // macOS one is held to it on a build that is not for macOS.
        let clock = Clock::new();
        let now = clock.at(5000);

        for (left_hand, label, decides) in [
            (LeftHand::AltATwice, LeftHand::AltATwice.approve_chord(), Action::Approve),
            (LeftHand::CmdShiftA, LeftHand::CmdShiftA.approve_chord(), Action::Approve),
            (LeftHand::HERE, DENY_CHORD, Action::Deny),
            (LeftHand::HERE, STREAM_CHORD, Action::Toggle(Toggle::Stream)),
            (LeftHand::HERE, CLOSE_CHORD, Action::Toggle(Toggle::Close)),
            (LeftHand::HERE, REVIEW_CHORD, Action::Toggle(Toggle::Review)),
        ] {
            let chords = named(label);
            // Every key the label mentions, against every modifier
            // combination there is -- so a label naming two keys is held to
            // the rule on both, and a chord that works on the wrong one of
            // them fails here. `Alt+A` twice approving while `Alt+Shift+A`
            // twice does not is exactly this check.
            let mut keys: Vec<Key> = chords.iter().map(|(key, _, _)| *key).collect();
            keys.dedup();
            for key in keys {
                for m in every_modifier_combination() {
                    // Control has three spellings and a backend may send any
                    // of them; they are one modifier, and the label spells it
                    // once.
                    let control = m.ctrl || m.command || m.mac_cmd;
                    let presses = chords.iter().find_map(|(named_key, wanted, presses)| {
                        (*named_key == key
                            && control == wanted.ctrl
                            && m.shift == wanted.shift
                            && m.alt == wanted.alt)
                            .then_some(*presses)
                    });
                    let mut guard = Guard::taking(clock.at(0), left_hand);
                    let decided: Vec<bool> = (0..presses.unwrap_or(2))
                        .map(|_| guard.judge(&press(key, m), m, Keyboard::Asking, now) == decides)
                        .collect();
                    // Only the last press of a chord the label names.
                    let named_last: Vec<bool> = (1..=presses.unwrap_or(2))
                        .map(|n| presses == Some(n))
                        .collect();
                    assert_eq!(
                        decided, named_last,
                        "{label:?} and the guard disagree about {key:?} with {m:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_label_with_several_chords_in_it_is_read_as_several_and_not_as_one() {
        // The parser above is the whole of what holds the labels to the rule,
        // so a parser that quietly read a three-line label as one chord with
        // every modifier held would agree with any rule at all.
        assert_eq!(
            named("Ctrl+Enter\nShift+Enter"),
            vec![(Key::Enter, Modifiers::CTRL, 1), (Key::Enter, Modifiers::SHIFT, 1)]
        );
        assert_eq!(named("Alt+S"), vec![(Key::S, Modifiers::ALT, 1)]);
        let alt_shift = Modifiers { alt: true, shift: true, ..Modifiers::NONE };
        assert_eq!(named("Alt+Shift+A"), vec![(Key::A, alt_shift, 1)]);

        // Lines naming different keys, and a line naming a chord pressed
        // twice: both are what the third approval chord needs read
        // correctly, and neither was possible to write before it existed.
        assert_eq!(
            named(APPROVE_CHORD),
            vec![
                (Key::Enter, Modifiers::CTRL, 1),
                (Key::Enter, Modifiers::SHIFT, 1),
                (Key::A, Modifiers::ALT, 2),
            ],
            "the label on the Approve button is not the three chords it looks like"
        );
        let control_shift = Modifiers { ctrl: true, shift: true, ..Modifiers::NONE };
        assert_eq!(
            named(LeftHand::CmdShiftA.approve_chord()),
            vec![
                (Key::Enter, Modifiers::CTRL, 1),
                (Key::Enter, Modifiers::SHIFT, 1),
                (Key::A, control_shift, 1),
            ],
            "the macOS label is not the three chords it looks like"
        );
    }

    #[test]
    fn on_macos_option_a_is_a_letter_and_cmd_shift_a_approves_once() {
        // The report: on macOS each try at Alt+A twice typed an `å` into the
        // note, because Option is how a Mac types one.
        let clock = Clock::new();
        let now = clock.at(5000);
        let option = Modifiers::ALT;
        let option_shift = Modifiers { alt: true, shift: true, ..Modifiers::NONE };
        let cmd_shift = Modifiers { mac_cmd: true, command: true, shift: true, ..Modifiers::NONE };
        let cmd = Modifiers { mac_cmd: true, command: true, ..Modifiers::NONE };
        // One press of A with `m` held, judged at `when`.
        let a = |guard: &mut Guard, m: Modifiers, keyboard: Keyboard, when: Instant| {
            guard.judge(&press(Key::A, m), m, keyboard, when)
        };

        // The letters reach the note field, and approve nothing however often.
        for m in [option, option_shift] {
            let mut guard = Guard::taking(clock.at(0), LeftHand::CmdShiftA);
            for _ in 0..3 {
                assert_eq!(a(&mut guard, m, Keyboard::Asking, now), Action::Passthrough);
            }
        }
        // Cmd+A is the field's select-all, and stays it.
        let mut guard = Guard::taking(clock.at(0), LeftHand::CmdShiftA);
        assert_eq!(a(&mut guard, cmd, Keyboard::Asking, now), Action::Passthrough);

        // One press decides, wherever there is a question and the guard is open.
        for keyboard in [Keyboard::Asking, Keyboard::Composing, Keyboard::Reading] {
            let mut guard = Guard::taking(clock.at(0), LeftHand::CmdShiftA);
            assert_eq!(a(&mut guard, cmd_shift, keyboard, now), Action::Approve, "{keyboard:?}");
        }
        // And nowhere else: not while the guard is shut, not on a window
        // with nothing to decide, and not by a held key repeating.
        let mut guard = Guard::taking(clock.at(0), LeftHand::CmdShiftA);
        let shut = clock.at(100);
        assert_eq!(a(&mut guard, cmd_shift, Keyboard::Asking, shut), Action::Ignored);
        assert_eq!(a(&mut guard, cmd_shift, Keyboard::Watching, now), Action::Ignored);
        let held = egui::Event::Key {
            key: Key::A,
            physical_key: None,
            pressed: true,
            repeat: true,
            modifiers: cmd_shift,
        };
        assert_eq!(guard.judge(&held, cmd_shift, Keyboard::Asking, now), Action::Ignored);

        // Everywhere else, Alt+A twice is still the chord.
        let mut guard = Guard::taking(clock.at(0), LeftHand::AltATwice);
        assert_eq!(a(&mut guard, option, Keyboard::Asking, now), Action::Ignored);
        assert_eq!(a(&mut guard, option, Keyboard::Asking, now), Action::Approve);
        let mut guard = Guard::taking(clock.at(0), LeftHand::AltATwice);
        assert_eq!(a(&mut guard, cmd_shift, Keyboard::Asking, now), Action::Passthrough);
    }

    #[test]
    fn only_a_bare_escape_denies() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);

        let denying: Vec<Modifiers> = every_modifier_combination()
            .into_iter()
            .filter(|m| asking(&guard, &press(Key::Escape, *m), *m, now) == Action::Deny)
            .collect();

        // A denial nobody chose still spends the one decision this window has.
        assert_eq!(denying, vec![Modifiers::NONE]);
    }

    // ---- the window that is only being watched ---------------------------

    #[test]
    fn the_three_keys_that_keep_a_window_are_bare_and_are_only_bare_there() {
        // Bare letters, because the note field went with the question. The
        // same letters while a question is on screen are letters, which is
        // what the reader is typing into the field that is still there.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        for key in [Key::E, Key::O, Key::Space] {
            let bare = press(key, Modifiers::NONE);
            assert_eq!(
                watched(&guard, &bare, Modifiers::NONE, now),
                Action::Keep,
                "{key:?} does not keep a window with nothing to decide"
            );
            assert_eq!(
                asking(&guard, &bare, Modifiers::NONE, now),
                Action::Passthrough,
                "{key:?} was taken from a window whose note field is on screen"
            );
        }
    }

    #[test]
    fn nearly_the_keep_key_is_not_the_keep_key() {
        // Exact, for the reason `approves` is: `Ctrl+E` is a line
        // editor and `Alt+O` is halfway into somebody's window-manager chord,
        // and neither of them is a person asking to keep this window.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        for m in every_modifier_combination().into_iter().filter(|m| !m.is_none()) {
            for key in [Key::E, Key::O, Key::Space] {
                assert_ne!(
                    watched(&guard, &press(key, m), m, now),
                    Action::Keep,
                    "{key:?} with {m:?} kept the window"
                );
            }
        }
    }

    #[test]
    fn alt_c_means_the_copy_on_a_window_that_has_nothing_left_to_tick() {
        // One chord, two meanings, decided by which kind of window it lands
        // on -- and the two are not mistakable for each other. See "The same
        // key in two phases".
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        let chord = press(Key::C, Modifiers::ALT);

        assert_eq!(
            watched(&guard, &chord, Modifiers::ALT, now),
            Action::Copy
        );
        assert_eq!(
            asking(&guard, &chord, Modifiers::ALT, now),
            Action::Toggle(Toggle::Close),
            "the box chord stopped working on the window that has the box"
        );
        // And the other box chord is inert where there is no box: a window
        // showing a finished command has nothing left to stream.
        let stream = press(Key::S, Modifiers::ALT);
        assert_eq!(
            watched(&guard, &stream, Modifiers::ALT, now),
            Action::Passthrough,
            "a chord for a control that is not on the window was taken anyway"
        );
    }

    #[test]
    fn a_watched_windows_keys_wait_out_the_guard_like_everything_else() {
        // None of them can be regretted -- a kept window is closed with the
        // key beside it, and a clipboard is overwritten by the next copy --
        // so the clock is not what makes them safe. They are on it because
        // `classify` is the one door, and an exemption would be a second.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        for (event, m) in [
            (press(Key::E, Modifiers::NONE), Modifiers::NONE),
            (press(Key::C, Modifiers::ALT), Modifiers::ALT),
        ] {
            assert_eq!(
                watched(&guard, &event, m, clock.at(749)),
                Action::Ignored,
                "{event:?} was acted on during the guard"
            );
        }
    }

    #[test]
    fn a_watched_window_still_gives_a_widget_the_keys_that_are_not_ours() {
        // There is a scroll area on a finished window, and the keys that move
        // it belong to the reader. Taking every key because three of them
        // mean something would be a window that cannot be read.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        for key in [Key::PageDown, Key::ArrowDown, Key::Home] {
            assert_eq!(
                watched(&guard, &press(key, Modifiers::NONE), Modifiers::NONE, now),
                Action::Passthrough,
                "{key:?} was taken out of the frame"
            );
        }
    }

    #[test]
    fn enter_decides_nothing_on_a_watched_window_either() {
        // Deliberately unbound. Bare Enter means nothing anywhere in hatch,
        // and the reflex is that it confirms: somebody hammering it at an
        // approval must not find that they have closed the window that opened
        // under it.
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        for m in every_modifier_combination() {
            assert_eq!(
                watched(&guard, &press(Key::Enter, m), m, now),
                Action::Ignored,
                "Enter with {m:?} did something to a window that is only being watched"
            );
        }
    }

    #[test]
    fn escape_closes_a_watched_window_and_says_so_in_one_word() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let now = clock.at(5000);
        assert_eq!(
            watched(&guard, &press(Key::Escape, Modifiers::NONE), Modifiers::NONE, now),
            Action::Deny,
            "Escape stopped meaning the one thing it means on every window"
        );
    }

    // ---- what else is in flight -----------------------------------------

    #[test]
    fn the_guard_covers_the_mouse_as_well_as_the_keyboard() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let click = egui::Event::PointerButton {
            pos: egui::pos2(10.0, 10.0),
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        };
        assert_eq!(asking(&guard, &click, Modifiers::NONE, clock.at(100)), Action::Ignored);
        assert_eq!(asking(&guard, &click, Modifiers::NONE, clock.at(800)), Action::Passthrough);
    }

    #[test]
    fn nearly_the_chord_is_not_the_chord() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        for m in [
            Modifiers::CTRL | Modifiers::ALT,
            Modifiers::CTRL | Modifiers::SHIFT,
            Modifiers::SHIFT | Modifiers::ALT,
            Modifiers::ALT,
        ] {
            let event = press(Key::Enter, m);
            assert_eq!(asking(&guard, &event, m, clock.at(5000)), Action::Ignored, "{m:?}");
        }
    }

    #[test]
    fn letting_go_of_the_chord_is_not_a_second_approval() {
        let clock = Clock::new();
        let guard = Guard::new(clock.at(0));
        let release = egui::Event::Key {
            key: Key::Enter,
            physical_key: None,
            pressed: false,
            repeat: false,
            modifiers: Modifiers::CTRL,
        };
        assert_eq!(asking(&guard, &release, Modifiers::CTRL, clock.at(5000)), Action::Passthrough);
    }

    // ---- the wiring, against a real egui context -------------------------
    //
    // No display is needed for any of this: egui's own input handling is what
    // is under test, so these run wherever the unit tests run.

    /// Finish a pass and throw away what a real integration would upload.
    fn end_pass(ctx: &egui::Context) {
        // epaint refuses to be dropped holding texture deltas nobody applied.
        ctx.end_pass().textures_delta.clear();
    }

    /// Hand `events` to a real egui frame, run [`intercept`] where the app
    /// runs it, and report what came out and what egui was left holding.
    fn one_frame(
        guard: &mut Guard,
        now: Instant,
        events: Vec<egui::Event>,
    ) -> (Vec<Action>, Vec<egui::Event>, bool) {
        let ctx = egui::Context::default();
        ctx.begin_pass(egui::RawInput { events, ..Default::default() });
        let actions = intercept(guard, &ctx, Keyboard::Asking, now);
        let left = ctx.input(|i| i.events.clone());
        // egui's own "Space or Enter activates the focused widget" test.
        let would_activate = ctx.input(|i| i.key_pressed(Key::Enter) || i.key_pressed(Key::Space));
        end_pass(&ctx);
        (actions, left, would_activate)
    }

    #[test]
    fn a_burst_the_guard_shut_out_is_not_left_in_eguis_queue_for_a_widget() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let burst = vec![press(Key::Enter, Modifiers::CTRL); 20];
        let (actions, left, would_activate) = one_frame(&mut guard, clock.at(100), burst);
        assert!(actions.is_empty(), "{actions:?}");
        assert!(left.is_empty(), "{left:?}");
        assert!(!would_activate, "egui would still have activated a focused widget");
    }

    #[test]
    fn enter_is_taken_out_of_the_frame_even_once_the_guard_is_open() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let events = vec![press(Key::Enter, Modifiers::NONE)];
        let (actions, left, would_activate) = one_frame(&mut guard, clock.at(5000), events);
        assert!(actions.is_empty(), "{actions:?}");
        assert!(left.is_empty(), "{left:?}");
        assert!(!would_activate, "a plain Enter could still activate a focused widget");
    }

    #[test]
    fn ordinary_typing_still_reaches_the_widgets_once_the_guard_is_open() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let typed = vec![egui::Event::Text("no thanks".to_string())];
        let (actions, left, _) = one_frame(&mut guard, clock.at(5000), typed.clone());
        assert!(actions.is_empty(), "{actions:?}");
        assert_eq!(left, typed, "the note field would never see a keystroke");
    }

    #[test]
    fn the_frame_that_hands_the_window_focus_shuts_the_guard_before_it_judges_the_burst() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let arriving =
            vec![egui::Event::WindowFocused(true), press(Key::Enter, Modifiers::CTRL)];
        let (actions, _, _) = one_frame(&mut guard, clock.at(5000), arriving);
        assert!(actions.is_empty(), "focus arrived with the keystroke and did not stop it");
    }

    #[test]
    fn one_keypress_is_judged_once_however_many_passes_the_frame_takes() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let ctx = egui::Context::default();
        ctx.begin_pass(egui::RawInput {
            events: vec![press(Key::Enter, Modifiers::CTRL)],
            ..Default::default()
        });
        let first = intercept(&mut guard, &ctx, Keyboard::Asking, clock.at(5000));
        let second = intercept(&mut guard, &ctx, Keyboard::Asking, clock.at(5000));
        end_pass(&ctx);
        assert_eq!(first, vec![Action::Approve]);
        assert!(second.is_empty(), "the same keypress was judged twice: {second:?}");
    }

    #[test]
    fn a_window_the_compositor_says_is_unfocused_acts_on_nothing() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        let ctx = egui::Context::default();
        let mut raw = egui::RawInput {
            events: vec![press(Key::Enter, Modifiers::CTRL)],
            ..Default::default()
        };
        raw.viewports.get_mut(&raw.viewport_id).expect("root viewport").focused = Some(false);
        ctx.begin_pass(raw);
        // Well past the ordinary guard, well inside the unfocused grace.
        let actions = intercept(&mut guard, &ctx, Keyboard::Asking, clock.at(2000));
        end_pass(&ctx);
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[test]
    fn a_compositor_saying_focused_every_frame_does_not_restart_the_clock() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        // Every frame reports the same thing, because that is what a viewport
        // does. Nothing has changed, so nothing may restart the guard: a
        // clock reset once a frame is a clock that never runs out, and a
        // window whose buttons never enable cannot be denied either.
        for ms in [100, 300, 500, 700, 900] {
            let ctx = egui::Context::default();
            let mut raw = egui::RawInput::default();
            raw.viewports.get_mut(&raw.viewport_id).expect("root viewport").focused = Some(true);
            ctx.begin_pass(raw);
            intercept(&mut guard, &ctx, Keyboard::Asking, clock.at(ms));
            end_pass(&ctx);
        }
        let event = press(Key::Enter, Modifiers::CTRL);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(900)), Action::Approve);
    }

    #[test]
    fn a_focus_change_the_compositor_never_announced_still_reaches_the_guard() {
        let clock = Clock::new();
        let mut guard = Guard::new(clock.at(0));
        // Focus was lost and the event never arrived; only the viewport says so.
        guard.focus_lost(clock.at(1000));
        let ctx = egui::Context::default();
        let mut raw = egui::RawInput::default();
        raw.viewports.get_mut(&raw.viewport_id).expect("root viewport").focused = Some(true);
        ctx.begin_pass(raw);
        intercept(&mut guard, &ctx, Keyboard::Asking, clock.at(2000));
        end_pass(&ctx);
        let event = press(Key::Enter, Modifiers::CTRL);
        // Re-armed at 2000: shut just after, open well after. Never stuck shut.
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(2100)), Action::Ignored);
        assert_eq!(asking(&guard, &event, Modifiers::CTRL, clock.at(2800)), Action::Approve);
    }
}
