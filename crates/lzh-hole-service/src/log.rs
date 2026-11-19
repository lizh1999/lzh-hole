//! Timestamped, rate-bounded daemon log lines.
//!
//! launchd redirects the daemon's stderr to `/var/log/lzh-hole/daemon.stderr.log`,
//! so every line written here lands there. Lines look like
//!
//! ```text
//! 2026-11-19 12:22:55.361 +0800 WARN  peer 10.203.0.2(gzs398af): session healthy -> starting
//! ```
//!
//! which sorts and greps alongside `log show` output. The daemon only logs
//! lifecycle events and state transitions, never per-packet activity, and a
//! token bucket bounds the worst case anyway: a flapping link cannot fill the
//! disk. Suppressed lines are counted and reported once logging resumes.
//!
//! Callers must never pass secrets. Public-key short ids, overlay addresses,
//! endpoints, interface names and error text are fine; PSKs, seeds and signed
//! payload bytes are not.

use std::cell::RefCell;
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Severity of one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO ",
            Self::Warn => "WARN ",
            Self::Error => "ERROR",
        }
    }
}

/// Lines admitted back to back before the bucket starts throttling.
const BURST: u32 = 200;
/// One more line is admitted every this often once the burst is spent, so the
/// sustained worst case is 600 lines an hour.
const REFILL_EVERY: Duration = Duration::from_secs(6);
/// A single line is cut at this many bytes.
const MAX_LINE_BYTES: usize = 1024;

#[derive(Debug)]
struct Limiter {
    tokens: u32,
    last_refill: Option<Instant>,
    suppressed: u64,
}

/// What the limiter decided for one line.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    /// Write the line, first reporting this many suppressed lines if non-zero.
    Write {
        suppressed_before: u64,
    },
    Suppress,
}

impl Limiter {
    const fn new() -> Self {
        Self {
            tokens: BURST,
            last_refill: None,
            suppressed: 0,
        }
    }

    fn admit(&mut self, now: Instant) -> Admission {
        let last = *self.last_refill.get_or_insert(now);
        let elapsed = now.saturating_duration_since(last);
        let earned = elapsed.as_millis() / REFILL_EVERY.as_millis();
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(BURST);
            self.last_refill = Some(if self.tokens == BURST {
                now
            } else {
                last + REFILL_EVERY * earned
            });
        }
        if self.tokens == 0 {
            self.suppressed = self.suppressed.saturating_add(1);
            return Admission::Suppress;
        }
        self.tokens -= 1;
        Admission::Write {
            suppressed_before: std::mem::take(&mut self.suppressed),
        }
    }
}

thread_local! {
    // The daemon runs on a current-thread runtime, so one limiter per thread
    // is one limiter per daemon; it also keeps parallel tests independent.
    static LIMITER: RefCell<Limiter> = const { RefCell::new(Limiter::new()) };
}

/// Write one line, subject to the rate bound. Never panics and never fails the
/// caller: a log that cannot be written is simply lost.
pub(crate) fn emit(level: Level, message: fmt::Arguments<'_>) {
    let admission = LIMITER.with(|limiter| limiter.borrow_mut().admit(Instant::now()));
    let Admission::Write { suppressed_before } = admission else {
        return;
    };
    let stamp = timestamp(SystemTime::now());
    if suppressed_before > 0 {
        write_line(&format!(
            "{stamp} {} log: {suppressed_before} lines suppressed by the rate limit",
            Level::Warn.as_str()
        ));
    }
    write_line(&format!(
        "{stamp} {} {}",
        level.as_str(),
        sanitize(&message.to_string())
    ));
}

/// Collapse control characters, so one call is always exactly one line, and
/// cut the line at [`MAX_LINE_BYTES`] on a character boundary.
fn sanitize(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_LINE_BYTES));
    for character in message.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + character.len_utf8() > MAX_LINE_BYTES {
            out.push_str(" …");
            break;
        }
        out.push(character);
    }
    out
}

/// Local wall-clock time with millisecond precision and the UTC offset, in
/// the same layout as `log show`.
fn timestamp(now: SystemTime) -> String {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (seconds, millis) = (since.as_secs(), since.subsec_millis());
    let fallback = || format!("unix:{seconds}.{millis:03}");
    let Ok(time) = libc::time_t::try_from(seconds) else {
        return fallback();
    };
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: `time` and `tm` are live for the whole call; localtime_r is the
    // reentrant variant and writes only through the pointer it is given.
    let result = unsafe { libc::localtime_r(&time, tm.as_mut_ptr()) };
    if result.is_null() {
        return fallback();
    }
    // SAFETY: `tm` started zeroed, which is a valid `libc::tm`, and
    // localtime_r succeeded, so every field now holds the converted time.
    let tm = unsafe { tm.assume_init() };
    let offset_minutes = tm.tm_gmtoff / 60;
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let offset_minutes = offset_minutes.abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{millis:03} {sign}{:02}{:02}",
        i64::from(tm.tm_year) + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        offset_minutes / 60,
        offset_minutes % 60,
    )
}

#[cfg(not(test))]
fn write_line(line: &str) {
    use std::io::Write;
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
}

#[cfg(test)]
thread_local! {
    static CAPTURED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn write_line(line: &str) {
    CAPTURED.with(|captured| {
        let mut captured = captured.borrow_mut();
        if captured.len() < 4096 {
            captured.push(line.to_owned());
        }
    });
}

/// Every line this thread logged since the last call.
#[cfg(test)]
pub(crate) fn take_captured() -> Vec<String> {
    CAPTURED.with(|captured| std::mem::take(&mut *captured.borrow_mut()))
}

macro_rules! info {
    ($($arg:tt)*) => {
        $crate::log::emit($crate::log::Level::Info, format_args!($($arg)*))
    };
}

macro_rules! warning {
    ($($arg:tt)*) => {
        $crate::log::emit($crate::log::Level::Warn, format_args!($($arg)*))
    };
}

macro_rules! error {
    ($($arg:tt)*) => {
        $crate::log::emit($crate::log::Level::Error, format_args!($($arg)*))
    };
}

pub(crate) use {error, info, warning};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_call_is_one_bounded_line() {
        assert_eq!(sanitize("a\nb\r\tc"), "a b  c");
        let long = "é".repeat(MAX_LINE_BYTES);
        let cut = sanitize(&long);
        assert!(cut.len() <= MAX_LINE_BYTES + " …".len());
        assert!(cut.ends_with(" …"));
        assert!(!cut.contains('\n'));
    }

    #[test]
    fn timestamps_are_local_with_millis_and_offset() {
        let stamp = timestamp(UNIX_EPOCH + Duration::from_millis(1_795_062_175_361));
        // "YYYY-MM-DD HH:MM:SS.mmm +HHMM"
        assert_eq!(stamp.len(), 29, "{stamp}");
        assert_eq!(&stamp[19..23], ".361");
        assert!(matches!(&stamp[24..25], "+" | "-"), "{stamp}");
        assert!(stamp.starts_with("2026-11-1"), "{stamp}");
    }

    #[test]
    fn the_limiter_bounds_bursts_and_reports_what_it_dropped() {
        let start = Instant::now();
        let mut limiter = Limiter::new();
        for _ in 0..BURST {
            assert_eq!(
                limiter.admit(start),
                Admission::Write {
                    suppressed_before: 0
                }
            );
        }
        for _ in 0..5 {
            assert_eq!(limiter.admit(start), Admission::Suppress);
        }
        // Not yet a full refill period: still throttled.
        assert_eq!(
            limiter.admit(start + REFILL_EVERY - Duration::from_millis(1)),
            Admission::Suppress
        );
        // One period later exactly one line is admitted, carrying the count.
        assert_eq!(
            limiter.admit(start + REFILL_EVERY),
            Admission::Write {
                suppressed_before: 6
            }
        );
        assert_eq!(limiter.admit(start + REFILL_EVERY), Admission::Suppress);
        // A long quiet period refills only up to the burst.
        let later = start + REFILL_EVERY * (BURST * 10);
        for _ in 0..BURST {
            assert!(matches!(limiter.admit(later), Admission::Write { .. }));
        }
        assert_eq!(limiter.admit(later), Admission::Suppress);
    }

    #[test]
    fn emitted_lines_carry_level_and_message() {
        let _ = take_captured();
        info!("hello {}", 7);
        warning!("careful\nnow");
        error!("bad");
        let lines = take_captured();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with(" INFO  hello 7"), "{}", lines[0]);
        assert!(lines[1].ends_with(" WARN  careful now"), "{}", lines[1]);
        assert!(lines[2].ends_with(" ERROR bad"), "{}", lines[2]);
    }
}
