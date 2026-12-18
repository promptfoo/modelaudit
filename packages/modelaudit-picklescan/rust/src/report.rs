use pyo3::conversion::IntoPyObjectExt;
use pyo3::prelude::*;
use pyo3::types::IntoPyDict;
use std::borrow::Cow;

pub(crate) type Detail = (&'static str, DetailValue);

#[derive(Clone)]
pub(crate) enum DetailValue {
    String(String),
    Int(i64),
    UInt(usize),
    Float(f64),
    Bool(bool),
    List(Vec<DetailValue>),
    Dict(Vec<Detail>),
    None,
}

impl<'py> IntoPyObject<'py> for &DetailValue {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        match self {
            DetailValue::String(value) => value.into_bound_py_any(py),
            DetailValue::Int(value) => value.into_bound_py_any(py),
            DetailValue::UInt(value) => value.into_bound_py_any(py),
            DetailValue::Float(value) => value.into_bound_py_any(py),
            DetailValue::Bool(value) => value.into_bound_py_any(py),
            DetailValue::None => Ok(py.None().into_bound(py)),
            DetailValue::List(values) => values.into_bound_py_any(py),
            DetailValue::Dict(values) => Ok(values.into_py_dict(py)?.into_any()),
        }
    }
}

#[derive(Clone, IntoPyObjectRef)]
pub(crate) struct Finding {
    pub(crate) message: String,
    pub(crate) severity: &'static str,
    pub(crate) location: Option<String>,
    pub(crate) rule_code: Option<&'static str>,
    #[pyo3(into_py_with = detail_field_to_py)]
    pub(crate) details: Vec<Detail>,
    pub(crate) why: Option<&'static str>,
}

type BudgetGlobal = (Option<String>, Option<String>, &'static str, Option<bool>);
pub(crate) type FindingDedupeKey = (
    String,
    Option<String>,
    Option<&'static str>,
    Option<Box<BudgetGlobal>>,
);

impl Finding {
    pub(crate) fn is_nested_budget_global(&self) -> bool {
        self.rule_code == Some("POST_BUDGET_GLOBAL")
            && self.details.iter().any(|(key, _)| *key == "nested_details")
    }

    pub(crate) fn dedupe_key(&self) -> FindingDedupeKey {
        // Decoded streams in one literal can share a source and relative opcode offset.
        let global = self.is_nested_budget_global().then(|| {
            let mut details = self.details.as_slice();
            while let Some(nested) = details.iter().find_map(|(key, value)| match value {
                DetailValue::Dict(inner) if *key == "nested_details" => Some(inner.as_slice()),
                _ => None,
            }) {
                details = nested;
            }
            Box::new((
                detail_string(details, "module"),
                detail_string(details, "name"),
                self.severity,
                detail_bool(details, "reduce_proximate"),
            ))
        });
        (
            self.message.clone(),
            self.location.clone(),
            self.rule_code,
            global,
        )
    }
}

#[derive(Clone, IntoPyObjectRef)]
pub(crate) struct Notice {
    pub(crate) message: String,
    pub(crate) severity: &'static str,
    pub(crate) location: Option<String>,
    pub(crate) code: Option<&'static str>,
    #[pyo3(into_py_with = detail_field_to_py)]
    pub(crate) details: Vec<Detail>,
}

pub(crate) type NoticeDedupeKey = (Option<&'static str>, Option<String>, String);

impl Notice {
    pub(crate) fn dedupe_key(&self) -> NoticeDedupeKey {
        (self.code, self.location.clone(), self.message.clone())
    }
}

#[derive(Clone, IntoPyObjectRef)]
pub(crate) struct ScanError {
    pub(crate) message: String,
    pub(crate) category: &'static str,
    pub(crate) location: Option<String>,
    pub(crate) exception_type: Option<&'static str>,
    #[pyo3(into_py_with = detail_field_to_py)]
    pub(crate) details: Vec<Detail>,
}

pub(crate) fn detail_string(details: &[Detail], key: &str) -> Option<String> {
    details.iter().find_map(|(name, value)| match value {
        DetailValue::String(value) if *name == key => Some(value.clone()),
        _ => None,
    })
}

pub(crate) fn detail_usize(details: &[Detail], key: &str) -> Option<usize> {
    details.iter().find_map(|(name, value)| match value {
        DetailValue::UInt(value) if *name == key => Some(*value),
        DetailValue::Int(value) if *name == key && *value >= 0 => Some(*value as usize),
        _ => None,
    })
}

pub(crate) fn detail_bool(details: &[Detail], key: &str) -> Option<bool> {
    details.iter().find_map(|(name, value)| match value {
        DetailValue::Bool(value) if *name == key => Some(*value),
        _ => None,
    })
}

pub(crate) fn text_field(key: &'static str, value: Option<impl Into<String>>) -> Detail {
    (
        key,
        value.map_or(DetailValue::None, |s| DetailValue::String(s.into())),
    )
}

pub(crate) fn scan_error_to_detail_value(error: ScanError) -> DetailValue {
    DetailValue::Dict(vec![
        text_field("message", Some(error.message)),
        text_field("category", Some(error.category)),
        text_field("location", error.location),
        text_field("exception_type", error.exception_type),
        ("details", DetailValue::Dict(error.details)),
    ])
}

pub(crate) fn notice_to_detail_value(notice: Notice) -> DetailValue {
    DetailValue::Dict(vec![
        text_field("message", Some(notice.message)),
        text_field("severity", Some(notice.severity)),
        text_field("location", notice.location),
        text_field("code", notice.code),
        ("details", DetailValue::Dict(notice.details)),
    ])
}

fn detail_field_to_py<'py>(
    details: Cow<'_, [Detail]>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(details.iter().into_py_dict(py)?.into_any())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_accessors_extract_typed_values() {
        let details = vec![
            (
                "import_reference",
                DetailValue::String("os.system".to_string()),
            ),
            ("position", DetailValue::UInt(42)),
            ("signed_position", DetailValue::Int(7)),
            ("negative", DetailValue::Int(-1)),
            ("invoked", DetailValue::Bool(false)),
        ];

        assert_eq!(
            detail_string(&details, "import_reference").as_deref(),
            Some("os.system")
        );
        assert_eq!(detail_usize(&details, "position"), Some(42));
        assert_eq!(detail_usize(&details, "signed_position"), Some(7));
        assert_eq!(detail_usize(&details, "negative"), None);
        assert_eq!(detail_bool(&details, "invoked"), Some(false));
        assert_eq!(detail_bool(&details, "position"), None);
    }

    #[test]
    fn notice_and_error_detail_values_preserve_contract_fields() {
        let notice = Notice {
            message: "partial".to_string(),
            severity: "info",
            location: Some("nested.pkl".to_string()),
            code: Some("parse_incomplete"),
            details: vec![("analysis_incomplete", DetailValue::Bool(true))],
        };
        let error = ScanError {
            message: "bad opcode".to_string(),
            category: "parse_error",
            location: None,
            exception_type: Some("ValueError"),
            details: vec![("position", DetailValue::UInt(3))],
        };

        match notice_to_detail_value(notice) {
            DetailValue::Dict(details) => {
                assert_eq!(
                    detail_string(&details, "message").as_deref(),
                    Some("partial")
                );
                assert_eq!(
                    detail_string(&details, "code").as_deref(),
                    Some("parse_incomplete")
                );
            }
            _ => panic!("notice detail should be a dict"),
        }
        match scan_error_to_detail_value(error) {
            DetailValue::Dict(details) => {
                assert_eq!(
                    detail_string(&details, "message").as_deref(),
                    Some("bad opcode")
                );
                assert_eq!(
                    detail_string(&details, "exception_type").as_deref(),
                    Some("ValueError")
                );
            }
            _ => panic!("error detail should be a dict"),
        }
    }
}
