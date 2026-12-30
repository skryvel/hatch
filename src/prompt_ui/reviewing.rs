//! The review screen: a finished command's output, held on the window until
//! its reader says what of it the agent may have.
//!
//! See [`crate::review`] for what a filter is and what the agent is told, and
//! [`crate::protocol::DaemonMsg::Review`] for how the output gets here. This
//! module is the person's half: what they see, what they can do to it, and
//! the one frame that answers.
//!
//! # What is on the screen is what is sent
//!
//! The panes below the filters draw the text that Send sends — not the
//! output with the removed lines struck through, and not the output beside a
//! description of the filters. A reader approves the result, never the
//! transformation, for the reason a write is approved as the bytes a patch
//! produced and not as the patch. Each pane's caption says how many of its
//! lines are going, so a filter that removed everything, or nothing, is
//! visible without scrolling.
//!
//! # Redacting, and hand editing
//!
//! A filter cannot take a token out of the middle of a line that has to stay,
//! and for a long time the only answer was to lose the line or edit it by
//! hand. The redaction field does it instead — see [`crate::review::Redactor`]
//! — and a reader who can describe the thing they are hiding needs nothing
//! more. It is the third field and the last one applied, so what it works on
//! is the lines the other two left.
//!
//! Hand editing stays, for what no pattern describes: the one value that is
//! only wrong in context. The reader turns the result into text they edit,
//! and it is allowed on three conditions that keep it safe and legible:
//!
//! * **It starts from the shaped result, and the fields stop.** Two ways
//!   of shaping the same text at once would leave the reader unable to say
//!   which of them made what is on the screen. While editing the three fields
//!   are drawn but disabled, and undoing the edits gives them back as they
//!   were.
//! * **The editor is the text that is sent**, with nothing between the two.
//!   The one thing an editor draws differently from the text is a character
//!   that draws as nothing, so the caption counts those when there are any
//!   and says they go as they are. The read-only panes have no such gap: they
//!   draw every one of them by name — see [`crate::render::unicode::reveal`].
//! * **Enter is the guard's except in the editor.** While an editor holds
//!   the keyboard, Enter and Shift+Enter break the line, and Ctrl+Enter or
//!   the left hand's chord send (Alt+A twice, or Cmd+Shift+A on macOS);
//!   everywhere else Enter stays the typing guard's — see
//!   [`super::guard`]. The agent is told only that the output was edited —
//!   which is also all it is told about a redaction, for the reason
//!   [`crate::review::heading`] gives.
//!
//! A selection in the editor has a context menu with one item, *Redact*,
//! which puts [`crate::review::REDACTION`] in place of every copy of the
//! selected text in the edits. See [`Draft::redact_everywhere`].
//!
//! # Keys
//!
//! The window is asking again, so it is [`super::guard::Keyboard::Asking`]:
//! the approve chord sends, Escape sends nothing, and both wait out the typing
//! guard, which starts again when this screen appears — see
//! [`super::guard::Guard::question_changed`]. Escape is the direction that
//! costs nothing to regret, as Deny is: nothing leaves the machine, and the
//! agent is told to ask.

use eframe::egui;

use super::guard;
use super::panes::{self, Shown};
use super::{
    Phase, PromptApp, REVIEW_LABEL, answer, centred_row, cluster_width, paint_guard_notice,
    primary, secondary, unfocusable, with_chord,
};
use crate::protocol::Release;
use crate::render::unicode::{reveal, scan};
use crate::review::{self, Captured, Matcher, PatternError, Redactor, Section, Sections};

/// What the reader is told before anything else on the screen.
///
/// First, because the reader who asked for this screen is asking whether the
/// thing they were worried about has already happened, and the answer is the
/// first thing they should not have to look for.
pub const NOTHING_SENT_YET: &str =
    "Nothing has been sent to the agent yet. Below is exactly what it receives when you press Send.";

/// The label on the button that sends what is on the screen.
pub const SEND_LABEL: &str = "Send this";

/// The label on the button that sends none of it.
pub const WITHHOLD_LABEL: &str = "Send nothing";

/// What happens when the review clock runs out, said beside it.
pub const EXPIRY: &str = "When it runs out, nothing is sent.";

/// What is said in place of a pane for a stream the command never wrote to.
///
/// It names the stream and says the command is the reason it is empty. The
/// distinction it carries is the whole point of drawing anything at all: a
/// missing pane could mean hatch withheld something, and this is a screen
/// whose entire subject is what is and is not being passed on.
fn nothing_printed(section: Section) -> String {
    format!("{}: the command printed nothing there, so there is no pane for it.", section.name())
}

/// The label on the note field.
///
/// The same words as the field beside the verdict, because it is the same
/// thing for the same reader: a note that goes to the agent in their name.
/// Which screen it was typed on is hatch's business, not something a person
/// should have to hold two vocabularies for. The daemon is what distinguishes
/// them where it matters -- see `crate::server::REVIEW_NOTE_PREFIX`.
pub const NOTE_LABEL: &str = "Note to the agent";

/// What the note field says about itself.
///
/// It names the thing a reader cannot otherwise tell from the screen: that
/// these words go *whichever* button is pressed. Withholding is where that
/// matters -- a person who sends nothing has the most to say and the least
/// reason to expect a field above two buttons to survive the one that sends
/// nothing.
pub const NOTE_HINT: &str = "Goes to the agent either way, including when you send nothing.";

/// What introduces the note typed beside the verdict, shown read-only above
/// this screen's own field.
///
/// Shown because a field that comes up empty after the reader typed into the
/// one before it reads as their words having been lost. They were not: the
/// daemon puts the verdict's note on the result whichever button is pressed
/// here. Shown and not pre-filled into the field, because the field's text is
/// a second note under a second label, and pre-filling would send the same
/// sentence twice.
pub const APPROVAL_NOTE_LEAD: &str = "Your note from the approval goes too:";

/// What the review box says about itself on this screen.
///
/// The box is the approval screen's own, label and chord included, because it
/// is the same remembered answer: one preference should not have two names.
/// What differs is when it acts. This output is already held, so ticking or
/// unticking here changes nothing about it, only what the next window does.
/// The sentence says that, so a reader who unticks it does not wonder why the
/// output is still in front of them.
pub const REVIEW_NEXT_HINT: &str = "From the next command on. This output is already held for you.";

/// The three fields' labels.
pub const KEEP_LABEL: &str = "Keep only lines containing";
pub const DROP_LABEL: &str = "Drop lines containing";
pub const REDACT_LABEL: &str = "Redact text matching";

/// How a pattern is read, said once under the two fields.
///
/// The whole of what a reader needs to predict a match: not a pattern
/// language, and not case. The sentence exists because the other reading is
/// the one a person who knows `grep` brings with them.
pub const FILTER_HINT: &str = "Plain text, not a pattern: a dot is a dot. Case is ignored. \
     Keep applies first, then drop, then the redaction below.";

/// How a redaction is read, said under its own field.
///
/// The opposite of [`FILTER_HINT`] in the one way that matters, and the two
/// sentences sit under the fields each of them describes so that neither can
/// be read as the rule for the other. A reader who knows `grep` was told the
/// filters are not that; they have to be told this one is.
pub const REDACT_HINT: &str = "A regular expression, not plain text: a dot matches any \
     character. Case is ignored. Each match is replaced by [redacted] and the rest of its line \
     is sent.";

/// What a filter the matcher refuses does to Send.
pub const PATTERN_REFUSED: &str =
    "A filter is too long, or there are too many: nothing can be sent until it is shorter.";

/// What a redaction the `regex` crate would not build does to Send, said with
/// the crate's own reason after it.
pub const REDACTION_REFUSED: &str = "That redaction cannot be used, so nothing can be sent:";

/// What the reader is told about a field that stopped Send.
///
/// A redaction says why, where a filter says only that it is too big. The
/// difference is that a redaction is a language a person can be wrong in, and
/// "unclosed group" is the whole of what they need to fix it; a pattern over
/// the bound is already described by the bound.
pub fn refusal_said(error: &PatternError) -> String {
    match error {
        PatternError::Refused(why) => format!("{REDACTION_REFUSED} {why}."),
        _ => PATTERN_REFUSED.to_string(),
    }
}

/// The button that turns the result into text to edit, and the one that
/// turns it back.
pub const EDIT_LABEL: &str = "Edit the text by hand";
pub const UNEDIT_LABEL: &str = "Undo my edits";

/// The id of the editor for the section called `name`.
///
/// Absolute rather than salted into whatever `Ui` happens to be drawing it,
/// because the caller that needs it is not drawing anything: the guard asks,
/// before any widget sees the frame, whether the thing holding the keyboard
/// is a text editor. See [`editing_has_the_keyboard`].
fn editor_id(name: &str) -> egui::Id {
    egui::Id::new(("hatch-review-editor", name))
}

/// At most the first 40 characters of `text`, and an ellipsis when that was
/// not all of it: enough of a selection to tell which one it was.
/// What `text` becomes when it is redacted: [`review::REDACTION`] in place of
/// each of its lines that has anything on it, and every line ending kept.
///
/// A paragraph stays as many lines as it was, so a redaction never joins two
/// lines, and what the rest of the output says about where things are -- an
/// error about line 40 -- still points where it did. A blank line has nothing
/// to hide and stays as it was.
fn redaction_of(text: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| {
            let body = line.trim_end_matches(['\n', '\r']);
            match body.trim().is_empty() {
                true => line.to_string(),
                false => format!("{}{}", review::REDACTION, &line[body.len()..]),
            }
        })
        .collect()
}

fn clipped(text: &str) -> String {
    let mut out: String = text.chars().take(40).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// Whether one of the review editors holds the keyboard right now.
///
/// The question a bare Enter turns on. Enter is the guard's own key
/// everywhere else -- if it reached a widget, egui would activate whatever
/// holds focus and the guard would be advice rather than a rule -- and a
/// text editor is the one widget for which that is not true, because what
/// Enter does there is type a character.
///
/// Asked of egui rather than of the draft's own editing flag, and the
/// difference is the whole safety of it: *being* in the editing mode is not
/// the same as the editor having the keyboard, and it is the second that
/// says a keypress is going into text rather than into a button.
pub fn editing_has_the_keyboard(ctx: &egui::Context) -> bool {
    let focused = ctx.memory(|memory| memory.focused());
    focused.is_some_and(|id| {
        [Section::Stdout, Section::Stderr, Section::Transcript]
            .iter()
            .any(|section| editor_id(section.name()) == id)
    })
}

/// What the reader is told while editing.
pub const EDITING_NOTE: &str = "Editing the text itself: the agent is told it was edited, not \
     what changed. The filters are set aside until you undo your edits.";

/// Which of the three fields the reader shapes the output with.
///
/// One enum for all three because everything a field does — hold what is
/// being typed, add it to a list, take one back — is the same work, and the
/// only place the three differ is what their patterns are then used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// Only lines containing a pattern stay.
    Keep,
    /// Lines containing a pattern go.
    Drop,
    /// What a pattern matches is replaced, and the rest of its line stays.
    Redact,
}

/// What the reader has done to the output so far.
///
/// Not a preference and not remembered: it belongs to the output on the
/// screen, and a filter carried into the next review would be shaping text
/// its reader has not read.
#[derive(Debug, Clone, Default)]
pub struct Draft {
    keep: Vec<String>,
    drop: Vec<String>,
    redact: Vec<String>,
    /// What is in each field, which counts as a pattern as it is typed: the
    /// result on the screen is the result of what the reader can see in the
    /// fields, not of what they have confirmed.
    keep_field: String,
    drop_field: String,
    redact_field: String,
    /// The text as the reader has edited it, once they have started to.
    edits: Option<Sections<String>>,
    /// What the reader wants to say to the agent about this output.
    ///
    /// Here and not on [`PromptApp`] beside the verdict's note, for the same
    /// reason the rest of this struct is here: it belongs to the output being
    /// reviewed. The verdict's note has already been sent by the time this
    /// screen exists, and a field that arrived pre-filled with it would offer
    /// to send the same sentence twice.
    note: String,
}

impl Draft {
    /// The patterns one filter holds, the field's own text included.
    pub fn patterns(&self, filter: Filter) -> Vec<String> {
        let (added, field) = match filter {
            Filter::Keep => (&self.keep, &self.keep_field),
            Filter::Drop => (&self.drop, &self.drop_field),
            Filter::Redact => (&self.redact, &self.redact_field),
        };
        review::meaningful(&added.iter().chain([field]).collect::<Vec<_>>())
    }

    /// The field one filter is typed into.
    pub fn field(&mut self, filter: Filter) -> &mut String {
        match filter {
            Filter::Keep => &mut self.keep_field,
            Filter::Drop => &mut self.drop_field,
            Filter::Redact => &mut self.redact_field,
        }
    }

    /// The patterns already added to one filter, without its field.
    pub fn added(&self, filter: Filter) -> &[String] {
        match filter {
            Filter::Keep => &self.keep,
            Filter::Drop => &self.drop,
            Filter::Redact => &self.redact,
        }
    }

    /// Move the field's text into the filter's list, so another can be typed.
    ///
    /// Nothing about the result changes: the field already counted.
    pub fn add(&mut self, filter: Filter) {
        let text = std::mem::take(self.field(filter));
        if text.trim().is_empty() {
            return;
        }
        match filter {
            Filter::Keep => self.keep.push(text),
            Filter::Drop => self.drop.push(text),
            Filter::Redact => self.redact.push(text),
        }
    }

    /// Take one added pattern back out.
    pub fn remove(&mut self, filter: Filter, index: usize) {
        let list = match filter {
            Filter::Keep => &mut self.keep,
            Filter::Drop => &mut self.drop,
            Filter::Redact => &mut self.redact,
        };
        if index < list.len() {
            list.remove(index);
        }
    }

    /// Whether the reader is editing the text rather than filtering it.
    pub fn editing(&self) -> bool {
        self.edits.is_some()
    }

    /// The output as all three fields leave it, with how much each section's
    /// redactions did.
    ///
    /// Keep and drop choose the lines, and the redaction is applied to what
    /// they left — the order [`FILTER_HINT`] states, and the only one in
    /// which each field means what it says: lines are chosen by what they
    /// hold, so a redaction that ran first would hide a line from the filter
    /// aimed at it.
    ///
    /// # Errors
    ///
    /// A pattern any of the three refuses; see [`Matcher::new`] and
    /// [`Redactor::new`]. Nothing is sent while one stands, rather than
    /// something other than what the fields say.
    fn shaped(
        &self,
        output: &Sections<Captured>,
    ) -> Result<Sections<review::Redacted>, PatternError> {
        let keep = Matcher::new(&self.patterns(Filter::Keep))?;
        let drop = Matcher::new(&self.patterns(Filter::Drop))?;
        let redactor = Redactor::new(&self.patterns(Filter::Redact))?;
        Ok(output.map(|_, captured| {
            review::redact(&review::filter(&captured.text, &keep, &drop), &redactor)
        }))
    }

    /// The output as the fields leave it.
    ///
    /// # Errors
    ///
    /// As [`Draft::shaped`].
    pub fn filtered(&self, output: &Sections<Captured>) -> Result<Sections<String>, PatternError> {
        Ok(self.shaped(output)?.map(|_, redacted| redacted.text.clone()))
    }

    /// How many lines of each section a redaction changed, or `None` when
    /// there is nothing to say about one: no redaction typed, or an edit
    /// under way with the fields set aside.
    ///
    /// On the screen, never in the answer. See [`review::Redacted::lines`]
    /// for why a reader needs it: a pattern that matched nothing leaves a
    /// result identical to one with no redaction on it. Worked out a second
    /// time rather than carried out of [`Draft::result`], which keeps the
    /// result one thing; the pass is over at most hatch's output cap and only
    /// happens while a redaction is typed.
    pub fn redacted(&self, output: &Sections<Captured>) -> Option<Sections<usize>> {
        if self.editing() || self.patterns(Filter::Redact).is_empty() {
            return None;
        }
        Some(self.shaped(output).ok()?.map(|_, redacted| redacted.lines))
    }

    /// What Send would send now.
    ///
    /// # Errors
    ///
    /// As [`Draft::filtered`], and only while not editing: an edit is text,
    /// and text cannot be refused.
    pub fn result(&self, output: &Sections<Captured>) -> Result<Sections<String>, PatternError> {
        match &self.edits {
            Some(edits) => Ok(edits.clone()),
            None => self.filtered(output),
        }
    }

    /// Start editing, from what the three fields leave — redactions included,
    /// so an edit never reveals what one of them took. Does nothing while a
    /// pattern is refused, since there is then no result to start from.
    pub fn start_editing(&mut self, output: &Sections<Captured>) {
        if let Ok(filtered) = self.filtered(output) {
            self.edits = Some(filtered);
        }
    }

    /// Throw the edits away and give the filters back.
    pub fn stop_editing(&mut self) {
        self.edits = None;
    }

    /// Put [`review::REDACTION`] in place of every copy of `text` in every
    /// section being edited, and say how many there were.
    ///
    /// Every copy and not the one selected: a value worth hiding once is
    /// worth hiding wherever the output repeats it, and a reader who meant
    /// one copy can still edit the rest back. Text that runs across lines,
    /// a paragraph, is redacted line by line -- see [`redaction_of`] -- so
    /// no two lines are joined. Nothing happens outside editing, or for text
    /// that is blank.
    pub fn redact_everywhere(&mut self, text: &str) -> usize {
        if text.trim().is_empty() {
            return 0;
        }
        let redaction = redaction_of(text);
        let Some(edits) = self.edits.as_mut() else { return 0 };
        let sections: Vec<&mut String> = match edits {
            Sections::Streams { stdout, stderr } => vec![stdout, stderr],
            Sections::Transcript { transcript } => vec![transcript],
        };
        let mut found = 0;
        for section in sections {
            let here = section.matches(text).count();
            if here > 0 {
                *section = section.replace(text, &redaction);
                found += here;
            }
        }
        found
    }

    /// How many copies of `text` the sections being edited hold.
    pub fn copies(&self, text: &str) -> usize {
        match &self.edits {
            Some(Sections::Streams { stdout, stderr }) => {
                stdout.matches(text).count() + stderr.matches(text).count()
            }
            Some(Sections::Transcript { transcript }) => transcript.matches(text).count(),
            None => 0,
        }
    }

    /// The text being edited, one section of it, while editing.
    pub fn edited(&mut self, section: Section) -> Option<&mut String> {
        match (self.edits.as_mut()?, section) {
            (Sections::Streams { stdout, .. }, Section::Stdout) => Some(stdout),
            (Sections::Streams { stderr, .. }, Section::Stderr) => Some(stderr),
            (Sections::Transcript { transcript }, Section::Transcript) => Some(transcript),
            _ => None,
        }
    }

    /// The answer Send gives, or `None` while there is nothing it could send.
    ///
    /// The keep patterns go with it always, edited or not. They are the one
    /// claim the agent may hear, and the daemon repeats them only where the
    /// text bears them out — see [`crate::review::Trimmed::of`] — so a claim
    /// an edit has made untrue is not repeated.
    pub fn release(&self, output: &Sections<Captured>) -> Option<Release> {
        let result = self.result(output).ok()?;
        Some(Release::Send {
            output: result,
            kept: self.patterns(Filter::Keep),
            note: self.note.clone(),
        })
    }

    /// The field the note is typed into.
    pub fn note(&mut self) -> &mut String {
        &mut self.note
    }

    /// What has been typed into it.
    pub fn note_text(&self) -> &str {
        &self.note
    }
}

impl PromptApp {
    /// Send what is on the screen, if the window is asking and there is
    /// something Send could send.
    ///
    /// One method for the button and the chord, for the reason
    /// [`PromptApp::approval`] is one.
    pub(super) fn send_review(&mut self) {
        let Some(review) = self.state.review() else { return };
        let Some(release) = self.draft.release(&review.output) else { return };
        let frame = self.state.release(release);
        answer(&mut self.out, &mut self.state, frame);
    }

    /// Send none of it.
    pub(super) fn withhold_review(&mut self) {
        // The note goes with a withholding as it goes with a send. This is
        // the arm it matters most on: the agent is told to stop asking and
        // to ask the person instead, and without their words that is a
        // refusal with nothing to act on.
        let note = self.draft.note_text().to_string();
        let frame = self.state.release(Release::Withhold { note });
        answer(&mut self.out, &mut self.state, frame);
    }

    /// The review screen's body: what ran, the filters, and the output as it
    /// will go.
    pub(super) fn reviewer(&mut self, ui: &mut egui::Ui, title: &str) {
        let Some(review) = self.state.review().cloned() else { return };
        let quiet = ui.visuals().weak_text_color();

        // What ran, named once, as the viewer names it: the question is about
        // this command's output, and output nobody can place is output the
        // reader has to remember the provenance of. One row of it, so a long
        // command cannot take the rows the output needs: see
        // `panes::draw_command_line`.
        ui.horizontal_wrapped(|ui| {
            if self.state.runs_as_root() {
                panes::draw_root_mark(ui);
            }
            ui.label(egui::RichText::new(title).strong());
        });
        if let Some(Shown::Command { raw, .. }) = self.state.shown() {
            panes::draw_command_line(ui, raw);
        }
        ui.label(egui::RichText::new(NOTHING_SENT_YET).strong());
        ui.separator();

        let editing = self.draft.editing();
        ui.add_enabled_ui(!editing, |ui| {
            let label_width = [KEEP_LABEL, DROP_LABEL, REDACT_LABEL]
                .iter()
                .map(|label| super::text_width(ui, label, egui::TextStyle::Body))
                .fold(0.0, f32::max);
            // The two that choose lines, under the sentence that says how
            // their patterns are read; then the one that rewrites them, under
            // the sentence that says how its own are. Each rule sits under the
            // fields it governs, because the two rules are opposites.
            for filter in [Filter::Keep, Filter::Drop] {
                self.filter_row(ui, filter, label_width);
            }
            ui.label(egui::RichText::new(FILTER_HINT).small().color(quiet));
            self.filter_row(ui, Filter::Redact, label_width);
            ui.label(egui::RichText::new(REDACT_HINT).small().color(quiet));
        });
        let result = self.draft.result(&review.output);
        if let Err(error) = &result {
            ui.label(
                egui::RichText::new(refusal_said(error))
                    .strong()
                    .color(ui.visuals().error_fg_color),
            );
        }
        if editing {
            ui.label(egui::RichText::new(EDITING_NOTE).small().color(ui.visuals().warn_fg_color));
        }
        ui.separator();

        let released: Option<Vec<String>> =
            result.ok().map(|sections| sections.iter().map(|(_, text)| text.clone()).collect());
        let redacted: Option<Vec<usize>> = self
            .draft
            .redacted(&review.output)
            .map(|counts| counts.iter().map(|(_, lines)| *lines).collect());
        let captured: Vec<(Section, Captured)> =
            review.output.iter().map(|(section, captured)| (section, captured.clone())).collect();

        // The wrap box is the viewer's, with the viewer's chord and the same
        // remembered answer: one choice about how output is drawn, wherever
        // it is. The page keys are said beside it, because paging is the one
        // thing on this window with no control to print its key on. See
        // `guard::PAGE_KEYS`.
        let mut wrap = self.wrap;
        let wrapped = ui
            .horizontal(|ui| {
                let wrapped = ui.add(egui::Checkbox::new(
                    &mut wrap,
                    with_chord(egui::RichText::new(super::WRAP_LABEL).small(), guard::WRAP_CHORD),
                ));
                ui.label(
                    egui::RichText::new(guard::PAGE_KEYS)
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
                wrapped.changed()
            })
            .inner;
        if wrapped {
            self.set_wrap(wrap);
        }

        // A pane over nothing is a column of empty screen where the output
        // the reader is actually deciding about could have been. The index
        // is carried along because `released` and `redacted` are parallel to
        // the *whole* capture, not to what is drawn of it.
        let drawn: Vec<usize> =
            (0..captured.len()).filter(|&index| !captured[index].1.text.is_empty()).collect();
        for (section, _) in captured.iter().filter(|(_, c)| c.text.is_empty()) {
            // Said, and not merely left out. A reader looking at one pane
            // where there are normally two has to be able to tell "the
            // command printed nothing there" from "hatch is not showing you
            // this", and only one of those is true.
            ui.label(
                egui::RichText::new(nothing_printed(*section))
                    .small()
                    .color(ui.visuals().weak_text_color()),
            );
        }
        // Nothing is still nothing: the command ran and printed on neither
        // stream, and `ui.columns(0, ..)` divides the width by zero.
        if drawn.is_empty() {
            return;
        }
        ui.columns(drawn.len(), |columns| {
            for (column, &index) in columns.iter_mut().zip(&drawn) {
                let (section, captured) = &captured[index];
                let sent = released.as_ref().map(|texts| texts[index].as_str());
                let changed = redacted.as_ref().map(|counts| counts[index]);
                self.section_pane(column, *section, captured, sent, changed);
            }
        });
    }

    /// One filter: its label, its field, the patterns already added to it.
    fn filter_row(&mut self, ui: &mut egui::Ui, filter: Filter, label_width: f32) {
        let label = match filter {
            Filter::Keep => KEEP_LABEL,
            Filter::Drop => DROP_LABEL,
            Filter::Redact => REDACT_LABEL,
        };
        let mut removed = None;
        let mut add = false;
        ui.horizontal_wrapped(|ui| {
            // Right-aligned in a column as wide as the longer label, so the
            // two fields start at one edge and each label is read against
            // the field it names.
            ui.allocate_ui_with_layout(
                egui::vec2(label_width, ui.spacing().interact_size.y),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| ui.label(label),
            );
            ui.add(
                egui::TextEdit::singleline(self.draft.field(filter))
                    .desired_width(12.0 * ui.text_style_height(&egui::TextStyle::Body))
                    .char_limit(review::MAX_PATTERN_BYTES),
            );
            let typed = !self.draft.field(filter).trim().is_empty();
            add = ui.add_enabled(typed, egui::Button::new("Add another").sense(egui::Sense::CLICK)).clicked();
            for (index, pattern) in self.draft.added(filter).iter().enumerate() {
                // The pattern the reader typed, and a way to take it back. A
                // button of its own rather than a label, so the thing to
                // press to undo it is the thing that names it.
                if secondary(ui, &format!("{pattern}  ×")).clicked() {
                    removed = Some(index);
                }
            }
        });
        if add {
            self.draft.add(filter);
        }
        if let Some(index) = removed {
            self.draft.remove(filter, index);
        }
    }

    /// One section of the output: how much of it is going, and the text that
    /// is — or the text being edited, while the reader edits.
    ///
    /// `sent` is `None` while a pattern is refused, when nothing is going.
    /// `redacted` is how many of its lines a redaction changed, and `None`
    /// when there is no redaction to report on — see [`Draft::redacted`].
    fn section_pane(
        &mut self,
        ui: &mut egui::Ui,
        section: Section,
        captured: &Captured,
        sent: Option<&str>,
        redacted: Option<usize>,
    ) {
        let name = section.name();
        let total = review::lines(&captured.text).count();
        let mut caption = match (self.draft.editing(), sent) {
            (true, _) => format!("{name} — edited by hand"),
            (false, Some(sent)) => {
                let going = review::lines(sent).count();
                let mut said = format!("{name} — {going} of {total} lines will be sent");
                // Said even when it is none, which is the number the reader
                // most needs: a redaction that matched nothing leaves a screen
                // identical to one with no redaction typed, and "0 redacted"
                // is the only thing that tells them it missed.
                if let Some(lines) = redacted {
                    said.push_str(&format!(", {lines} of them redacted"));
                }
                said
            }
            (false, None) => format!("{name} — nothing can be sent yet"),
        };
        if captured.truncated {
            caption.push_str("; hatch's output cap cut it short");
        }
        ui.label(egui::RichText::new(caption).small().strong());
        // Above the pane and not under the editor, where a pane that takes
        // the height it is given would push it off the window: this is the
        // one thing the editor draws differently from what is sent, and it
        // has to be on the screen for that to be a disclosure.
        let hidden = self.draft.edited(section).map_or(0, |text| scan(text).invisible);
        if hidden > 0 {
            ui.label(
                egui::RichText::new(format!(
                    "{hidden} character(s) in the text below draw as nothing, and are sent as \
                     they are."
                ))
                .small()
                .color(ui.visuals().warn_fg_color),
            );
        }

        let row = ui.text_style_height(&egui::TextStyle::Monospace);
        let paging = self.paging;
        panes::pane_frame(ui).show(ui, |ui| {
            ui.set_min_height(ui.available_height());
            // The line at the top of the pane, and whether it was the editor,
            // as of the last frame. A reader who starts or stops editing is
            // put back on that line: the two views are laid out apart, so an
            // offset in points is not a place both of them agree on.
            let place = egui::Id::new(("hatch-review-place", name));
            let editing = self.draft.editing();
            let was = ui.data(|data| data.get_temp::<(bool, f32)>(place));
            // Wrapped, the pane scrolls down only and both views break a long
            // line at its edge. A place is then a height rather than a line,
            // and the two views wrap at the same width, so it is near enough
            // the same text.
            let wrap = self.wrap;
            let scroll = match wrap {
                true => egui::ScrollArea::vertical(),
                false => egui::ScrollArea::both(),
            };
            let mut scroll = scroll
                .id_salt(("hatch-review", name))
                .auto_shrink([false, false])
                // A bar across an output that fits is a control for nothing,
                // drawn under the text of every short review.
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded);
            if let Some((was_editing, line)) = was
                && was_editing != editing
            {
                scroll = scroll.vertical_scroll_offset(line * row);
            }
            let id = editor_id(name);
            // The selection as it was before this frame's pointer reached
            // the editor. A right-click is a press, and egui's editor moves
            // its cursor to any press, so by the time a context menu opens
            // what was selected is gone. Held while the menu is up, because
            // that is when it is the thing being acted on.
            let secondary = ui.input(|input| {
                let pointer = &input.pointer;
                pointer.button_down(egui::PointerButton::Secondary)
                    || pointer.button_released(egui::PointerButton::Secondary)
            });
            let (picked_id, menu_id) = (id.with("picked"), id.with("menu"));
            let menu_was_open = ui.data(|data| data.get_temp::<bool>(menu_id)).unwrap_or(false);
            if !secondary && !menu_was_open {
                let picked = self.draft.edited(section).and_then(|text| {
                    let range = egui::TextEdit::load_state(ui.ctx(), id)?.cursor.char_range()?;
                    let [from, to] = range.sorted_cursors();
                    let (from, to) = (from.index.0, to.index.0);
                    let picked: String = text.chars().skip(from).take(to - from).collect();
                    Some(picked).filter(|picked| !picked.is_empty())
                });
                ui.data_mut(|data| match picked {
                    Some(picked) => {
                        data.insert_temp(picked_id, picked);
                    }
                    None => data.remove::<String>(picked_id),
                });
            }
            let picked = ui.data(|data| data.get_temp::<String>(picked_id));
            let mut redact = false;
            let copies = picked.as_deref().map_or(0, |picked| self.draft.copies(picked));
            if let Some(text) = self.draft.edited(section) {
                let shown = scroll.show(ui, |ui| {
                    let edited = egui::TextEdit::multiline(text)
                        // An id of its own, and an absolute one, so the guard
                        // can ask whether *this* holds the keyboard before it
                        // lets a bare Enter through. See `editor_id`.
                        .id(id)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .show(ui);
                    edited.response.context_menu(|ui| {
                        let usable =
                            picked.as_deref().is_some_and(|picked| !picked.trim().is_empty());
                        let copies = match copies {
                            1 => "1 copy".to_string(),
                            n => format!("{n} copies"),
                        };
                        let label = match (&picked, usable) {
                            (Some(picked), true) => match picked.trim_end().lines().count() {
                                1 => format!(
                                    "Redact \"{}\" ({copies})",
                                    reveal(&clipped(picked.trim_end_matches(['\n', '\r'])))
                                ),
                                lines => {
                                    let first = picked.trim_start().lines().next().unwrap_or("");
                                    format!(
                                        "Redact {lines} lines from \"{}\" ({copies})",
                                        reveal(&clipped(first))
                                    )
                                }
                            },
                            (Some(_), false) => "Redact: the selection is blank".to_string(),
                            (None, _) => "Redact: select some text first".to_string(),
                        };
                        if ui.add_enabled(usable, egui::Button::new(label)).clicked() {
                            redact = true;
                            ui.close();
                        }
                    });
                    let open = edited.response.context_menu_opened();
                    ui.data_mut(|data| data.insert_temp(menu_id, open));
                });
                ui.data_mut(|data| data.insert_temp(place, (true, shown.state.offset.y / row)));
                if redact && let Some(picked) = picked {
                    self.draft.redact_everywhere(&picked);
                    ui.data_mut(|data| data.remove::<String>(picked_id));
                }
                return;
            }
            let Some(sent) = sent else { return };
            if sent.is_empty() {
                // One reason only. A section the command printed nothing on
                // has no pane to say it in -- see `nothing_printed`, which
                // says it instead -- so everything that reaches here is a
                // section the *filters* emptied, which is a thing the reader
                // did and needs to see they did.
                ui.label(
                    egui::RichText::new("None of this will be sent.")
                        .color(ui.visuals().weak_text_color()),
                );
                return;
            }
            // Revealed line by line, so a character that would draw as
            // nothing or reorder its line is on the screen by name — see
            // `reveal` — and only the rows in view are laid out, because a
            // capture is up to a quarter of a megabyte and this is redrawn
            // on every keystroke in a filter.
            let lines: Vec<&str> = review::lines(sent).collect();
            // No gap between rows, as the editor has none between its lines.
            // The two share one scroll offset, and with a gap here a reader
            // who started editing landed further down the further down they
            // had read.
            ui.spacing_mut().item_spacing.y = 0.0;
            if wrap {
                // Every line, not only the rows in view: a wrapped line is as
                // tall as it wraps to, so which lines are in view cannot be
                // counted off a height. egui keeps each laid-out line between
                // frames and paints only those in view.
                let shown = scroll.show(ui, |ui| {
                    panes::page_by(ui, paging, row);
                    for line in &lines {
                        let bare = line.strip_suffix('\n').unwrap_or(line);
                        let text = egui::RichText::new(reveal(bare)).monospace();
                        ui.add(egui::Label::new(text).wrap());
                    }
                });
                ui.data_mut(|data| data.insert_temp(place, (false, shown.state.offset.y / row)));
                return;
            }
            let shown = scroll.show_rows(ui, row, lines.len(), |ui, range| {
                panes::page_by(ui, paging, row);
                for line in &lines[range] {
                    let bare = line.strip_suffix('\n').unwrap_or(line);
                    ui.add(egui::Label::new(egui::RichText::new(reveal(bare)).monospace()).extend());
                }
            });
            ui.data_mut(|data| data.insert_temp(place, (false, shown.state.offset.y / row)));
        });
    }

    /// Everything below the review: how the run ended, the clock, and the
    /// buttons that answer.
    ///
    /// The buttons are the verdict buttons' shape and size, in the verdict
    /// buttons' place, disabled while the typing guard is shut and with the
    /// same sentence painted across them: this is a decision in the same
    /// window, and a keystroke meant for another window must not make it.
    /// One row: what the reader wants to say about the output they are
    /// deciding on.
    ///
    /// # Why this screen has one at all
    ///
    /// The note beside a verdict is written before anybody knows what the
    /// command will print. This one is written while reading it, which is
    /// where a person actually has something to say: *I took the tokens out*,
    /// *it failed because the disk is full*, *stop retrying this*. Until it
    /// existed the only way to say any of that was to edit the output itself
    /// and type a sentence into it -- which made a person's words
    /// indistinguishable from the command's, and cost the agent the one thing
    /// it could otherwise rely on, that the text under `stdout:` is what the
    /// command printed.
    ///
    /// Outside the guard, unlike the buttons below it. The guard exists to
    /// stop a keystroke meant for another window *deciding* something, and
    /// typing here decides nothing: the note reaches the agent only on the
    /// frame Send or Withhold produces, both of which are guarded as they
    /// always were.
    fn review_note_row(&mut self, ui: &mut egui::Ui) {
        let quiet = ui.visuals().weak_text_color();
        let height = ui.spacing().interact_size.y.max(ui.text_style_height(&egui::TextStyle::Body));
        let width = cluster_width(ui);
        let earlier = self.note.trim();
        let earlier = (!earlier.is_empty()).then(|| format!("{APPROVAL_NOTE_LEAD} \u{201C}{earlier}\u{201D}"));
        ui.vertical_centered(|ui| {
            // Above the field, so it is read before anything is typed into it.
            if let Some(earlier) = earlier {
                ui.label(egui::RichText::new(earlier).small().color(quiet));
            }
            super::centred_row(ui, width, |ui| {
                ui.label(egui::RichText::new(NOTE_LABEL).small().color(quiet));
                // Never negative, however narrow the window has been dragged.
                let room = ui.available_width().max(height);
                ui.add_sized(
                    egui::vec2(room, height),
                    egui::TextEdit::singleline(self.draft.note()),
                );
            });
            ui.label(egui::RichText::new(NOTE_HINT).small().color(quiet));
        });
    }

    pub(super) fn review_row(&mut self, ui: &mut egui::Ui, guard_open: bool) {
        let visuals = ui.visuals().clone();
        let runs = self.runs();
        ui.vertical_centered(|ui| {
            if let Some(outcome) = self.state.outcome() {
                let (text, clean) = panes::outcome_text(outcome, runs);
                let colour = if clean { visuals.weak_text_color() } else { visuals.error_fg_color };
                ui.label(egui::RichText::new(text).color(colour).strong());
            }
            if let Some(left) = self.state.review_seconds_remaining(chrono::Utc::now()) {
                let colour = match panes::urgency(left) {
                    panes::Urgency::Calm => visuals.weak_text_color(),
                    panes::Urgency::Soon | panes::Urgency::Imminent => visuals.warn_fg_color,
                };
                ui.label(
                    egui::RichText::new(format!("{} — {EXPIRY}", panes::review_countdown_text(left)))
                        .color(colour),
                );
            }
        });
        ui.add_space(6.0);
        self.review_note_row(ui);
        ui.add_space(6.0);

        let sendable = self
            .state
            .review()
            .is_some_and(|review| self.draft.release(&review.output).is_some());
        let editing = self.draft.editing();
        let width = cluster_width(ui);
        let (mut send, mut withhold, mut edit) = (false, false, false);
        let buttons = ui
            .add_enabled_ui(guard_open, |ui| {
                let row = ui
                    .vertical_centered(|ui| {
                        centred_row(ui, width, |ui| {
                            send = ui
                                .add_enabled_ui(sendable, |ui| {
                                    // Shift+Enter breaks a line while an
                                    // editor has the keyboard, so the button
                                    // does not say it sends then.
                                    let chord = match editing_has_the_keyboard(ui.ctx()) {
                                        true => guard::APPROVE_CHORD_COMPOSING,
                                        false => guard::APPROVE_CHORD,
                                    };
                                    unfocusable(ui, primary(ui, SEND_LABEL, chord))
                                })
                                .inner
                                .clicked();
                            ui.add_space(super::PRIMARY_GAP);
                            let nothing = unfocusable(ui, primary(ui, WITHHOLD_LABEL, guard::DENY_CHORD));
                            withhold = nothing.clicked();
                            nothing.rect
                        })
                    })
                    .inner;
                ui.add_space(4.0);
                ui.vertical_centered(|ui| {
                    let label = if editing { UNEDIT_LABEL } else { EDIT_LABEL };
                    edit = secondary(ui, label).clicked();
                });
                row
            })
            .inner;
        // Outside the guard, like the note: it decides nothing about this
        // output, and the approval screen's boxes are not guarded either.
        ui.add_space(4.0);
        let mut review_now = self.review;
        let review_changed = ui
            .vertical_centered(|ui| {
                let changed = ui
                    .add(egui::Checkbox::new(
                        &mut review_now,
                        with_chord(egui::RichText::new(REVIEW_LABEL), guard::REVIEW_CHORD),
                    ))
                    .changed();
                ui.label(egui::RichText::new(REVIEW_NEXT_HINT).small().color(ui.visuals().weak_text_color()));
                changed
            })
            .inner;
        if review_changed {
            self.set_review(review_now);
        }
        if !guard_open {
            let over = egui::Rect::from_center_size(
                egui::pos2(ui.max_rect().center().x, buttons.center().y),
                egui::vec2(width, buttons.height()),
            );
            paint_guard_notice(ui, over);
        }

        if send {
            self.send_review();
        }
        if withhold {
            self.withhold_review();
        }
        if edit && self.state.phase() == Phase::Reviewing {
            match editing {
                true => self.draft.stop_editing(),
                false => {
                    if let Some(review) = self.state.review() {
                        let output = review.output.clone();
                        self.draft.start_editing(&output);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_takes_every_copy_of_the_selection_out_of_every_section() {
        let mut draft = Draft::default();
        let output = Sections::Streams {
            stdout: Captured { text: "token=hunter2\nok: hunter2\n".to_string(), truncated: false },
            stderr: Captured { text: "warn: hunter2 used\n".to_string(), truncated: false },
        };
        // Not editing: nothing to redact in.
        assert_eq!(draft.redact_everywhere("hunter2"), 0);
        draft.start_editing(&output);
        assert_eq!(draft.copies("hunter2"), 3);
        assert_eq!(draft.redact_everywhere("hunter2"), 3);
        assert_eq!(draft.edited(Section::Stdout).unwrap(), "token=[redacted]\nok: [redacted]\n");
        assert_eq!(draft.edited(Section::Stderr).unwrap(), "warn: [redacted] used\n");
        // Blank: refused.
        assert_eq!(draft.redact_everywhere("  "), 0);
        assert_eq!(clipped(&"x".repeat(50)).chars().count(), 41);
        assert_eq!(clipped("short"), "short");
    }

    #[test]
    fn a_redacted_paragraph_keeps_its_lines() {
        // The report: what needs hiding may be a whole paragraph and not a
        // term. Each line of it with anything on it becomes one redaction,
        // so the output keeps its shape: nothing is joined, and blank lines
        // and line endings stay as they were, CRLF included.
        let mut draft = Draft::default();
        let text = "before\nkey: one\r\n\nkey: two\nafter\n".to_string();
        let output = Sections::Streams {
            stdout: Captured { text, truncated: false },
            stderr: Captured { text: String::new(), truncated: false },
        };
        draft.start_editing(&output);
        // From part-way along one line to part-way along another.
        assert_eq!(draft.redact_everywhere(": one\r\n\nkey: two\naf"), 1);
        assert_eq!(
            draft.edited(Section::Stdout).unwrap(),
            "before\nkey[redacted]\r\n\n[redacted]\n[redacted]ter\n"
        );
        assert_eq!(redaction_of("a\n  \nb"), "[redacted]\n  \n[redacted]");
    }

    fn output() -> Sections<Captured> {
        Sections::Streams {
            stdout: Captured { text: "ok: one\ntoken=hunter2\nerror: two\n".to_string(), truncated: false },
            stderr: Captured { text: "error: on stderr\n".to_string(), truncated: false },
        }
    }

    fn stdout_of(sections: &Sections<String>) -> &str {
        match sections {
            Sections::Streams { stdout, .. } => stdout,
            Sections::Transcript { transcript } => transcript,
        }
    }

    #[test]
    fn an_untouched_draft_sends_the_output_as_it_was_captured() {
        let draft = Draft::default();
        let Some(Release::Send { output: sent, kept, .. }) = draft.release(&output()) else {
            panic!("an untouched draft could not be sent");
        };
        assert_eq!(sent, output().map(|_, captured| captured.text.clone()));
        assert!(kept.is_empty());
    }

    #[test]
    fn what_is_being_typed_counts_before_it_is_added() {
        // The result on the screen follows the field, not a button: a filter
        // the reader can see and that did nothing until confirmed would be a
        // screen showing a result other than the one Send sends.
        let mut draft = Draft::default();
        draft.field(Filter::Drop).push_str("TOKEN");
        let result = draft.result(&output()).unwrap();
        assert_eq!(stdout_of(&result), "ok: one\nerror: two\n");

        draft.add(Filter::Drop);
        assert!(draft.field(Filter::Drop).is_empty());
        assert_eq!(draft.added(Filter::Drop), ["TOKEN".to_string()]);
        assert_eq!(draft.result(&output()).unwrap(), result, "adding it changed what goes");

        draft.remove(Filter::Drop, 0);
        assert!(stdout_of(&draft.result(&output()).unwrap()).contains("hunter2"));
    }

    #[test]
    fn a_keep_pattern_goes_with_the_answer_and_a_drop_pattern_never_does() {
        let mut draft = Draft::default();
        draft.field(Filter::Keep).push_str("error");
        draft.add(Filter::Keep);
        draft.field(Filter::Drop).push_str("on std");
        let Some(Release::Send { output: sent, kept, .. }) = draft.release(&output()) else {
            panic!("no answer");
        };
        assert_eq!(kept, ["error".to_string()]);
        assert_eq!(stdout_of(&sent), "error: two\n");
        let Sections::Streams { stderr, .. } = &sent else { panic!() };
        assert!(stderr.is_empty(), "the drop filter did not reach stderr");
        let encoded = crate::protocol::encode(&Release::Send { output: sent.clone(), kept, note: String::new() }).unwrap();
        assert!(!encoded.contains("on std"), "the drop pattern rode along: {encoded}");
    }

    #[test]
    fn editing_starts_from_the_filtered_result_and_the_filters_stop_until_it_is_undone() {
        let mut draft = Draft::default();
        draft.field(Filter::Drop).push_str("ok:");
        draft.start_editing(&output());
        assert!(draft.editing());
        let text = draft.edited(Section::Stdout).expect("stdout is being edited");
        assert_eq!(text, "token=hunter2\nerror: two\n", "editing did not start from the filtered text");
        *text = text.replace("hunter2", "…");

        // A filter typed while editing changes nothing that goes.
        draft.field(Filter::Keep).push_str("nothing matches this");
        assert_eq!(stdout_of(&draft.result(&output()).unwrap()), "token=…\nerror: two\n");

        draft.stop_editing();
        assert!(!draft.editing());
        assert_eq!(draft.result(&output()).unwrap().iter().map(|(_, t)| t.len()).sum::<usize>(), 0);
    }

    #[test]
    fn a_redaction_leaves_the_rest_of_the_line_and_never_rides_along() {
        // The line the filters could only have lost whole goes, with the one
        // thing on it that could not go taken out.
        let mut draft = Draft::default();
        draft.field(Filter::Redact).push_str("hunter\\d");
        let Some(Release::Send { output: sent, kept, .. }) = draft.release(&output()) else {
            panic!("no answer");
        };
        assert_eq!(stdout_of(&sent), "ok: one\ntoken=[redacted]\nerror: two\n");
        assert!(kept.is_empty(), "a redaction was claimed as a keep pattern");
        let encoded =
            crate::protocol::encode(&Release::Send { output: sent.clone(), kept, note: String::new() }).unwrap();
        assert!(!encoded.contains("hunter"), "the redaction or its subject rode along: {encoded}");
    }

    #[test]
    fn a_redaction_applies_to_what_the_filters_left() {
        // Lines are chosen first and rewritten second. A redaction that ran
        // first would have hidden `token` from the keep filter aimed at it.
        let mut draft = Draft::default();
        draft.field(Filter::Keep).push_str("token");
        draft.add(Filter::Keep);
        draft.field(Filter::Redact).push_str("=.*");
        assert_eq!(stdout_of(&draft.result(&output()).unwrap()), "token[redacted]\n");
    }

    #[test]
    fn the_caption_is_told_how_many_lines_a_redaction_changed() {
        let mut draft = Draft::default();
        assert!(draft.redacted(&output()).is_none(), "counted with no redaction typed");

        draft.field(Filter::Redact).push_str("hunter\\d");
        let Some(Sections::Streams { stdout, stderr }) = draft.redacted(&output()) else {
            panic!("no counts");
        };
        assert_eq!((stdout, stderr), (1, 0));

        // The case the count exists for: a pattern that matched nothing
        // leaves a screen identical to one with no redaction on it.
        draft.field(Filter::Redact).clear();
        draft.field(Filter::Redact).push_str("nothing-like-this");
        let Some(Sections::Streams { stdout, .. }) = draft.redacted(&output()) else {
            panic!("no counts");
        };
        assert_eq!(stdout, 0);
        assert_eq!(draft.result(&output()).unwrap(), output().map(|_, c| c.text.clone()));

        // While editing there is nothing to count: the fields are set aside.
        draft.start_editing(&output());
        assert!(draft.redacted(&output()).is_none());
    }

    #[test]
    fn editing_starts_from_the_redacted_text() {
        // An edit that started from the unredacted text would put the token
        // back on the screen and into what Send sends.
        let mut draft = Draft::default();
        draft.field(Filter::Redact).push_str("hunter\\d");
        draft.start_editing(&output());
        let text = draft.edited(Section::Stdout).expect("stdout is being edited");
        assert_eq!(text, "ok: one\ntoken=[redacted]\nerror: two\n");
    }

    #[test]
    fn a_redaction_that_will_not_build_leaves_nothing_to_send_and_says_why() {
        let mut draft = Draft::default();
        draft.field(Filter::Redact).push_str("(unclosed");
        assert_eq!(draft.release(&output()), None);
        let Err(error) = draft.result(&output()) else {
            panic!("an unclosed group was accepted");
        };
        let said = refusal_said(&error);
        assert!(said.starts_with(REDACTION_REFUSED), "{said}");
        assert!(said.len() > REDACTION_REFUSED.len(), "no reason was given: {said}");
        assert_eq!(refusal_said(&PatternError::TooLong), PATTERN_REFUSED);
        draft.start_editing(&output());
        assert!(!draft.editing(), "an edit started from a result that does not exist");
    }

    #[test]
    fn a_refused_filter_leaves_nothing_to_send_rather_than_something_else() {
        let mut draft = Draft::default();
        draft.field(Filter::Drop).push_str(&"é".repeat(review::MAX_PATTERN_BYTES));
        assert_eq!(draft.release(&output()), None);
        draft.start_editing(&output());
        assert!(!draft.editing(), "an edit started from a result that does not exist");
    }
}
