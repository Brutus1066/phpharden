//! `phpharden why SETTING`: the value each part of PHP uses, the file and line that decides it,
//! and every earlier one it replaces.

use crate::audit::Audit;
use crate::config::{self, Setting};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Place {
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Row {
    pub php: String,
    pub part: String,
    /// What is used; None when no file sets it and phpharden does not know PHP's own value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used: Option<Place>,
    /// Environment variables the value depends on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Set earlier and replaced, the latest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<Place>,
    /// Values for some requests only, from `[PATH=]` and `[HOST=]` sections.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_for: Vec<Place>,
}

fn place(key: &str, s: &Setting) -> Place {
    Place {
        value: config::shown_setting(key, s),
        source: config::printable(&s.origin.describe()),
    }
}

pub fn rows(a: &Audit, key: &str) -> Vec<Row> {
    let mut out = Vec::new();
    for i in &a.installs {
        for p in i.parts.iter().filter(|p| p.installed) {
            let Some(e) = &p.effective else { continue };
            let used = e.get(key);
            let mut replaces: Vec<Place> = e
                .history
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, s)| place(key, s))
                .rev()
                .collect();
            let used_place = used.as_ref().map(|s| place(key, s));
            if let Some(at) = replaces.iter().position(|p| Some(p) == used_place.as_ref()) {
                replaces.remove(at);
            }
            out.push(Row {
                php: i.name.clone(),
                part: p.title.clone(),
                depends_on: used.map(|s| s.unresolved).unwrap_or_default(),
                used: used_place,
                replaces,
                only_for: e
                    .scoped
                    .iter()
                    .filter(|s| s.key == key)
                    .map(|s| Place {
                        value: config::shown(key, &s.value),
                        source: format!("{}:{} [{}]", s.file, s.line, s.scope),
                    })
                    .collect(),
            });
        }
    }
    out
}
