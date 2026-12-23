use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::cell::Cell;
use std::time::{Duration, Instant};

pub(crate) const TIME_CHECK_INTERVAL_OPCODES: usize = 4096;
pub(crate) const DEFAULT_TIMEOUT_S: f64 = 3600.0;
const MAX_TIMEOUT_S: f64 = 86_400.0;
pub(crate) const DEFAULT_MAX_OPCODES: usize = 1_000_000;
pub(crate) const DEFAULT_POST_BUDGET_SCAN_BYTES: usize = 100 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS: usize = 8 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_NESTED_PICKLE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_NESTED_DEPTH: usize = 2;

// Literal helpers run synchronously on the scanning thread, including during
// recursive scans. Restore the previous scope even on an early return or unwind.
thread_local! {
    static NESTED_WORK: Cell<Option<usize>> = const { Cell::new(None) };
    static LITERAL_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static LITERAL_TIMED_OUT: Cell<bool> = const { Cell::new(false) };
}

pub(crate) struct LiteralDeadline(Option<Instant>, bool, Option<usize>);

impl LiteralDeadline {
    pub(crate) fn enter(deadline: Instant) -> Self {
        Self(
            LITERAL_DEADLINE.replace(Some(deadline)),
            LITERAL_TIMED_OUT.replace(false),
            NESTED_WORK.replace(Some(256 * 1024 * 1024)),
        )
    }

    // Rejected suffixes still consume parser work. Zero is a sticky
    // incomplete-coverage marker even if the last opcode was STOP.
    pub(crate) fn charge_nested(cost: usize) -> bool {
        let Some(remaining) = NESTED_WORK.get() else {
            return true;
        };
        let remaining = remaining.saturating_sub(cost);
        NESTED_WORK.set(Some(remaining));
        remaining != 0
    }

    pub(crate) fn nested_limit_reached() -> bool {
        NESTED_WORK.get() == Some(0)
    }

    pub(crate) fn timed_out() -> bool {
        LITERAL_TIMED_OUT.get()
    }

    pub(crate) fn expired() -> bool {
        if Self::timed_out() {
            return true;
        }
        if LITERAL_DEADLINE
            .get()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            LITERAL_TIMED_OUT.set(true);
            return true;
        }
        false
    }
}

impl Drop for LiteralDeadline {
    fn drop(&mut self) {
        LITERAL_DEADLINE.set(self.0);
        LITERAL_TIMED_OUT.set(self.1);
        NESTED_WORK.set(self.2);
    }
}

pub(crate) struct ScanOptions {
    pub(crate) timeout_s: f64,
    pub(crate) max_opcodes: usize,
    pub(crate) post_budget_scan_bytes: usize,
    pub(crate) max_string_literal_scan_chars: usize,
    pub(crate) max_nested_pickle_bytes: usize,
    pub(crate) max_nested_depth: usize,
}

impl ScanOptions {
    pub(crate) fn from_py(options: &Bound<'_, PyDict>) -> PyResult<Self> {
        let timeout_s = match options.get_item("timeout_s")? {
            Some(value) => value.extract::<f64>()?,
            None => DEFAULT_TIMEOUT_S,
        };
        let timeout_s = normalized_timeout_s(timeout_s).ok_or_else(|| {
            PyValueError::new_err(format!(
                "timeout_s must be greater than 0 and finite, got {timeout_s:?}"
            ))
        })?;
        let limit = |key: &str, default| match options.get_item(key)? {
            Some(value) => value.extract::<usize>(),
            None => Ok(default),
        };
        let max_opcodes = limit("max_opcodes", DEFAULT_MAX_OPCODES)?;
        let post_budget_scan_bytes =
            limit("post_budget_scan_bytes", DEFAULT_POST_BUDGET_SCAN_BYTES)?;
        let max_string_literal_scan_chars = limit(
            "max_string_literal_scan_chars",
            DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS,
        )?;
        let max_nested_pickle_bytes =
            limit("max_nested_pickle_bytes", DEFAULT_MAX_NESTED_PICKLE_BYTES)?;
        if max_nested_pickle_bytes < 2 {
            return Err(PyValueError::new_err(
                "max_nested_pickle_bytes must be at least 2",
            ));
        }
        Ok(Self {
            timeout_s,
            max_opcodes,
            post_budget_scan_bytes,
            max_string_literal_scan_chars,
            max_nested_pickle_bytes,
            max_nested_depth: limit("max_nested_depth", DEFAULT_MAX_NESTED_DEPTH)?,
        })
    }
}

fn normalized_timeout_s(timeout_s: f64) -> Option<f64> {
    (timeout_s.is_finite() && timeout_s > 0.0).then(|| timeout_s.min(MAX_TIMEOUT_S))
}

fn timeout_duration(timeout_s: f64) -> Duration {
    Duration::from_secs_f64(normalized_timeout_s(timeout_s).unwrap_or(DEFAULT_TIMEOUT_S))
}

pub(crate) fn deadline_from_timeout(timeout_s: f64) -> Instant {
    let now = Instant::now();
    let duration = timeout_duration(timeout_s);
    now.checked_add(duration).unwrap_or_else(|| {
        now.checked_add(Duration::from_secs_f64(DEFAULT_TIMEOUT_S))
            .unwrap_or_else(|| now + Duration::from_secs(1))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_duration_clamps_excessive_values() {
        assert_eq!(normalized_timeout_s(1.0e18), Some(MAX_TIMEOUT_S));
        assert_eq!(timeout_duration(1.0e18), Duration::from_secs(86_400));
        assert_eq!(timeout_duration(f64::NAN), Duration::from_secs(3600));
    }
}
