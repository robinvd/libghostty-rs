//! Handling OSC (Operating System Command) escape sequences.

use std::{ffi::c_char, marker::PhantomData, mem::MaybeUninit};

use crate::{
    alloc::{Allocator, Object},
    error::{Result, from_result},
    ffi,
};

/// OSC (Operating System Command) sequence parser and command handling.
///
/// The parser operates in a streaming fashion, processing input byte-by-byte
/// to handle OSC sequences that may arrive in fragments across multiple reads.
/// This interface makes it easy to integrate into most environments and avoids
/// over-allocating buffers.
#[derive(Debug)]
pub struct Parser<'alloc>(Object<'alloc, ffi::OscParserImpl>);

impl<'alloc> Parser<'alloc> {
    /// Create a new OSC parser.
    pub fn new() -> Result<Self> {
        // SAFETY: A NULL allocator is always valid
        unsafe { Self::new_inner(std::ptr::null()) }
    }

    /// Create a new OSC parser with a custom allocator.
    ///
    /// See the [crate-level documentation](crate#memory-management-and-lifetimes)
    /// regarding custom memory management and lifetimes.
    pub fn new_with_alloc<'ctx: 'alloc>(alloc: &'alloc Allocator<'ctx>) -> Result<Self> {
        // SAFETY: Borrow checking should forbid invalid allocators
        unsafe { Self::new_inner(alloc.to_raw()) }
    }

    unsafe fn new_inner(alloc: *const ffi::Allocator) -> Result<Self> {
        let mut raw: ffi::OscParser = std::ptr::null_mut();
        let result = unsafe { ffi::ghostty_osc_new(alloc, &raw mut raw) };
        from_result(result)?;
        Ok(Self(Object::new(raw)?))
    }

    /// Reset an OSC parser instance to its initial state.
    ///
    /// Resets the parser state, clearing any partially parsed OSC sequences
    /// and returning the parser to its initial state. This is useful for
    /// reusing a parser instance or recovering from parse errors.
    pub fn reset(&mut self) {
        unsafe { ffi::ghostty_osc_reset(self.0.as_raw()) }
    }

    /// Parse the next byte in an OSC sequence.
    ///
    /// Processes a single byte as part of an OSC sequence. The parser maintains
    /// internal state to track the progress through the sequence. Call this
    /// function for each byte in the sequence data.
    ///
    /// When finished pumping the parser with bytes, call [`Parser::end`] to
    /// get the final result.
    pub fn next_byte(&mut self, byte: u8) {
        unsafe { ffi::ghostty_osc_next(self.0.as_raw(), byte) }
    }

    /// Finalize OSC parsing and retrieve the parsed command.
    ///
    /// Call this function after feeding all bytes of an OSC sequence to the parser
    /// using [`Parser::next_byte`] with the exception of the terminating character
    /// (ESC or ST). This function finalizes the parsing process and returns the
    /// parsed OSC command. Invalid commands will return a command with type
    /// [`CommandType::Invalid`].
    ///
    /// The terminator parameter specifies the byte that terminated the OSC
    /// sequence (typically 0x07 for BEL or 0x5C for ST after ESC).
    /// This information is preserved in the parsed command so that responses
    /// can use the same terminator format for better compatibility with the
    /// calling program. For commands that do not require a response, this
    /// parameter is ignored and the resulting command will not retain the
    /// terminator information.
    #[expect(clippy::missing_panics_doc, reason = "internal invariant")]
    pub fn end<'p>(&'p mut self, terminator: u8) -> Command<'p, 'alloc> {
        let raw = unsafe { ffi::ghostty_osc_end(self.0.as_raw(), terminator) };
        Command {
            inner: Object::new(raw).expect("command must not be null"),
            _parser: PhantomData,
        }
    }
}

impl Drop for Parser<'_> {
    fn drop(&mut self) {
        unsafe { ffi::ghostty_osc_free(self.0.as_raw()) }
    }
}

/// A parsed OSC (Operating System Command) command.
///
/// The command can be queried for its type and associated data.
#[derive(Debug)]
pub struct Command<'p, 'alloc> {
    inner: Object<'alloc, ffi::OscCommandImpl>,
    _parser: PhantomData<&'p Parser<'alloc>>,
}

/// ConEmu progress report state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressReportState {
    /// Remove the progress indicator.
    Remove,
    /// Set the progress indicator.
    Set,
    /// Error state.
    Error,
    /// Indeterminate state.
    Indeterminate,
    /// Pause state.
    Pause,
}

impl ProgressReportState {
    /// Convert from the raw FFI progress report state value.
    pub fn from_raw(raw: ffi::ProgressReportState::Type) -> Option<Self> {
        Some(match raw {
            ffi::ProgressReportState::REMOVE => Self::Remove,
            ffi::ProgressReportState::SET => Self::Set,
            ffi::ProgressReportState::ERROR => Self::Error,
            ffi::ProgressReportState::INDETERMINATE => Self::Indeterminate,
            ffi::ProgressReportState::PAUSE => Self::Pause,
            _ => return None,
        })
    }
}

/// A ConEmu progress report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressReport {
    /// The progress state.
    pub state: ProgressReportState,
    /// Progress percentage (0–100), or `None` if absent.
    pub progress: Option<u8>,
}

impl ProgressReport {
    /// Convert from the raw FFI progress report value.
    ///
    /// Returns `None` if the state is unrecognized or the progress value is
    /// outside the documented range (-1 or 0–100).
    pub fn from_raw(raw: ffi::ProgressReport) -> Option<Self> {
        let progress = match raw.progress {
            -1 => None,
            0..=100 => Some(raw.progress as u8),
            _ => return None,
        };
        Some(Self {
            state: ProgressReportState::from_raw(raw.state)?,
            progress,
        })
    }
}

impl<'p> Command<'p, '_> {
    /// Get the type of an OSC command.
    ///
    /// This can be used to determine what kind of command was parsed and
    /// what data might be available from it.
    #[must_use]
    pub fn command_type(self) -> CommandType<'p> {
        self.command_type_inner().unwrap_or(CommandType::Invalid)
    }

    fn command_type_inner(&self) -> Option<CommandType<'p>> {
        use ffi::OscCommandData as Data;
        use ffi::OscCommandType as Type;

        let raw_type = unsafe { ffi::ghostty_osc_command_type(self.inner.as_raw()) };
        Some(match raw_type {
            Type::CHANGE_WINDOW_TITLE => CommandType::ChangeWindowTitle {
                title: self.get_str(Data::CHANGE_WINDOW_TITLE_STR)?,
            },
            Type::CHANGE_WINDOW_ICON => CommandType::ChangeWindowIcon,
            Type::SEMANTIC_PROMPT => CommandType::SemanticPrompt,
            Type::CLIPBOARD_CONTENTS => CommandType::ClipboardContents,
            Type::REPORT_PWD => CommandType::ReportPwd,
            Type::MOUSE_SHAPE => CommandType::MouseShape,
            Type::COLOR_OPERATION => CommandType::ColorOperation,
            Type::KITTY_COLOR_PROTOCOL => CommandType::KittyColorProtocol,
            Type::SHOW_DESKTOP_NOTIFICATION => CommandType::ShowDesktopNotification {
                title: self.get_str(Data::SHOW_DESKTOP_NOTIFICATION_TITLE)?,
                body: self.get_str(Data::SHOW_DESKTOP_NOTIFICATION_BODY)?,
            },
            Type::HYPERLINK_START => CommandType::HyperlinkStart,
            Type::HYPERLINK_END => CommandType::HyperlinkEnd,
            Type::CONEMU_SLEEP => CommandType::ConemuSleep,
            Type::CONEMU_SHOW_MESSAGE_BOX => CommandType::ConemuShowMessageBox,
            Type::CONEMU_CHANGE_TAB_TITLE => CommandType::ConemuChangeTabTitle,
            Type::CONEMU_PROGRESS_REPORT => {
                let raw: ffi::ProgressReport = self.get(Data::CONEMU_PROGRESS_REPORT)?;
                let report = ProgressReport::from_raw(raw)?;
                CommandType::ConemuProgressReport {
                    state: report.state,
                    progress: report.progress,
                }
            }
            Type::CONEMU_WAIT_INPUT => CommandType::ConemuWaitInput,
            Type::CONEMU_GUIMACRO => CommandType::ConemuGuiMacro,
            Type::CONEMU_RUN_PROCESS => CommandType::ConemuRunProcess,
            Type::CONEMU_OUTPUT_ENVIRONMENT_VARIABLE => {
                CommandType::ConemuOutputEnvironmentVariable
            }
            Type::CONEMU_XTERM_EMULATION => CommandType::ConemuXtermEmulation,
            Type::CONEMU_COMMENT => CommandType::ConemuComment,
            Type::KITTY_TEXT_SIZING => CommandType::KittyTextSizing,

            _ => return None,
        })
    }

    fn get<T>(&self, tag: ffi::OscCommandData::Type) -> Option<T> {
        let mut value = MaybeUninit::<T>::zeroed();
        let result = unsafe {
            ffi::ghostty_osc_command_data(self.inner.as_raw(), tag, value.as_mut_ptr().cast())
        };

        if result {
            // SAFETY: Value should be initialized after successful call.
            Some(unsafe { value.assume_init() })
        } else {
            None
        }
    }

    fn get_str(&self, tag: ffi::OscCommandData::Type) -> Option<&'p str> {
        let mut ptr = MaybeUninit::<*const c_char>::zeroed();
        let result = unsafe {
            ffi::ghostty_osc_command_data(self.inner.as_raw(), tag, ptr.as_mut_ptr().cast())
        };
        if !result {
            return None;
        }
        let ptr = unsafe { ptr.assume_init() };
        if ptr.is_null() {
            return None;
        }
        let c_str = unsafe { std::ffi::CStr::from_ptr(ptr) };
        c_str.to_str().ok()
    }
}

/// Type of an OSC command.
#[repr(u32)]
#[derive(Debug, Clone, Default)]
#[expect(missing_docs, reason = "missing upstream docs")]
pub enum CommandType<'p> {
    #[default]
    Invalid,
    ChangeWindowTitle {
        /// Window title string data.
        title: &'p str,
    },
    ChangeWindowIcon,
    SemanticPrompt,
    ClipboardContents,
    ReportPwd,
    MouseShape,
    ColorOperation,
    KittyColorProtocol,
    ShowDesktopNotification {
        /// Notification title.
        title: &'p str,
        /// Notification body.
        body: &'p str,
    },
    HyperlinkStart,
    HyperlinkEnd,
    ConemuSleep,
    ConemuShowMessageBox,
    ConemuChangeTabTitle,
    ConemuProgressReport {
        /// Progress state.
        state: ProgressReportState,
        /// Progress percentage (0–100), or `None` if absent.
        progress: Option<u8>,
    },
    ConemuWaitInput,
    ConemuGuiMacro,
    ConemuRunProcess,
    ConemuOutputEnvironmentVariable,
    ConemuXtermEmulation,
    ConemuComment,
    KittyTextSizing,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc_9_notification() {
        let mut parser = Parser::new().expect("parser should initialize");
        for byte in b"9;hello world" {
            parser.next_byte(*byte);
        }
        let cmd = parser.end(0x07).command_type();
        assert!(
            matches!(
                cmd,
                CommandType::ShowDesktopNotification {
                    title: "",
                    body: "hello world",
                }
            ),
            "got {cmd:?}"
        );
    }

    #[test]
    fn osc_9_notification_empty_title() {
        let mut parser = Parser::new().expect("parser should initialize");
        for byte in b"9;" {
            parser.next_byte(*byte);
        }
        let cmd = parser.end(0x07).command_type();
        assert!(
            matches!(
                cmd,
                CommandType::ShowDesktopNotification {
                    title: "",
                    body: "",
                }
            ),
            "got {cmd:?}"
        );
    }

    #[test]
    fn osc_777_notification() {
        let mut parser = Parser::new().expect("parser should initialize");
        for byte in b"777;notify;title;body" {
            parser.next_byte(*byte);
        }
        let cmd = parser.end(0x07).command_type();
        assert!(
            matches!(
                cmd,
                CommandType::ShowDesktopNotification {
                    title: "title",
                    body: "body",
                }
            ),
            "got {cmd:?}"
        );
    }

    #[test]
    fn osc_9_progress_set_with_value() {
        let mut parser = Parser::new().expect("parser should initialize");
        for byte in b"9;4;1;50" {
            parser.next_byte(*byte);
        }
        let cmd = parser.end(0x07).command_type();
        assert!(
            matches!(
                cmd,
                CommandType::ConemuProgressReport {
                    state: ProgressReportState::Set,
                    progress: Some(50),
                }
            ),
            "got {cmd:?}"
        );
    }

    #[test]
    fn osc_9_progress_remove_no_value() {
        let mut parser = Parser::new().expect("parser should initialize");
        for byte in b"9;4;0" {
            parser.next_byte(*byte);
        }
        let cmd = parser.end(0x07).command_type();
        assert!(
            matches!(
                cmd,
                CommandType::ConemuProgressReport {
                    state: ProgressReportState::Remove,
                    progress: None,
                }
            ),
            "got {cmd:?}"
        );
    }

    #[test]
    fn osc_9_notification_invalid_utf8() {
        let mut parser = Parser::new().expect("parser should initialize");
        for byte in [b'9', b';', 0xff, 0xfe] {
            parser.next_byte(byte);
        }
        let cmd = parser.end(0x07).command_type();
        assert!(
            matches!(cmd, CommandType::Invalid),
            "expected Invalid for invalid UTF-8, got {cmd:?}"
        );
    }
}
