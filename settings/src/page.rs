//! The page `tun2socks-service settings show` prints, with labels already in
//! the user's language.

use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub struct ChoiceOption {
    pub value: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Row {
    Section { label: String },
    Info { label: String, value: String },
    Notice { label: String, body: String },
    Busy { label: String },
    Toggle { id: String, label: String, value: bool },
    Choice { id: String, label: String, value: String, options: Vec<ChoiceOption> },
    Button { id: String, label: String, danger: bool, confirm: Option<String> },
    Text { id: String, label: String, value: String, display: String, secret: bool, max: usize },
}

impl Row {
    /// The ID the helper knows the row by, for rows that change something.
    pub fn id(&self) -> Option<&str> {
        match self {
            Row::Toggle { id, .. }
            | Row::Choice { id, .. }
            | Row::Button { id, .. }
            | Row::Text { id, .. } => Some(id),
            _ => None,
        }
    }

    /// Rows the focus can rest on: controls and status info rows so a long page
    /// scrolls smoothly across them.
    pub fn focusable(&self) -> bool {
        !matches!(self, Row::Section { .. } | Row::Notice { .. } | Row::Busy { .. })
    }

    pub fn label(&self) -> &str {
        match self {
            Row::Section { label }
            | Row::Info { label, .. }
            | Row::Notice { label, .. }
            | Row::Busy { label }
            | Row::Toggle { label, .. }
            | Row::Choice { label, .. }
            | Row::Button { label, .. }
            | Row::Text { label, .. } => label,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub rows: Vec<Row>,
    /// Seconds until it is read again.
    pub refresh: f64,
}

/// What a row asks the helper to do.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Set(String, String),
    Press(String),
}

impl Action {
    pub fn id(&self) -> &str {
        match self {
            Action::Set(id, _) | Action::Press(id) => id,
        }
    }

    /// Command-line arguments passed to `tun2socks-service settings`.
    /// Values for `Set` are always delivered over stdin (`set-stdin ID`), never
    /// in argv, so secrets never appear in `/proc/<pid>/cmdline`.
    pub fn args(&self) -> Vec<&str> {
        match self {
            Action::Set(id, _) => vec!["set-stdin", id],
            Action::Press(id) => vec!["press", id],
        }
    }

    /// Optional stdin payload delivered to the helper process.
    pub fn stdin(&self) -> Option<&str> {
        match self {
            Action::Set(_, value) => Some(value),
            Action::Press(_) => None,
        }
    }
}

fn text(row: &Value, key: &str) -> String {
    row.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

impl Page {
    /// Reads the page; rows of a type this program does not know are left out.
    pub fn parse(json: &str) -> Result<Page, String> {
        let page: Value =
            serde_json::from_str(json).map_err(|e| format!("the settings are not valid JSON: {e}"))?;
        let rows = page
            .get("rows")
            .and_then(Value::as_array)
            .ok_or("the settings have no rows")?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let label = text(row, "label");
            let id = text(row, "id");
            let needs_id = || {
                if id.is_empty() {
                    Err(format!("the row {label:?} has no id"))
                } else {
                    Ok(id.clone())
                }
            };
            out.push(match row.get("type").and_then(Value::as_str).unwrap_or_default() {
                "section" => Row::Section { label },
                "info" => Row::Info { label, value: text(row, "value") },
                "notice" => Row::Notice { label, body: text(row, "body") },
                "busy" => Row::Busy { label },
                "toggle" => Row::Toggle {
                    id: needs_id()?,
                    label,
                    value: row.get("value").and_then(Value::as_bool).unwrap_or(false),
                },
                "choice" => {
                    let mut options = Vec::new();
                    if let Some(arr) = row.get("options").and_then(Value::as_array) {
                        for item in arr {
                            let val = text(item, "value");
                            let lbl = text(item, "label");
                            if !val.is_empty() {
                                options.push(ChoiceOption {
                                    label: if lbl.is_empty() { val.clone() } else { lbl },
                                    value: val,
                                });
                            }
                        }
                    }
                    if options.is_empty() {
                        return Err(format!("choice row {label:?} has no options"));
                    }
                    Row::Choice { id: needs_id()?, label, value: text(row, "value"), options }
                }
                "button" => Row::Button {
                    id: needs_id()?,
                    label,
                    danger: row.get("danger").and_then(Value::as_bool).unwrap_or(false),
                    confirm: Some(text(row, "confirm")).filter(|c| !c.is_empty()),
                },
                "text" => Row::Text {
                    id: needs_id()?,
                    label,
                    value: text(row, "value"),
                    display: text(row, "display"),
                    secret: row.get("secret").and_then(Value::as_bool).unwrap_or(false),
                    max: row
                        .get("max")
                        .and_then(Value::as_u64)
                        .map_or(200, |m| m.clamp(1, 2000) as usize),
                },
                _ => continue,
            });
        }
        let refresh = page
            .get("refresh")
            .and_then(Value::as_f64)
            .filter(|r| r.is_finite())
            .map_or(5.0, |r| r.clamp(1.0, 60.0));
        Ok(Page { rows: out, refresh })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_helpers_page() {
        let page = Page::parse(
            r#"{"rows":[
                {"type":"section","label":"Proxy"},
                {"type":"notice","label":"TCP only","body":"UDP skips TUN."},
                {"type":"toggle","id":"enabled","label":"Enable proxy","value":true},
                {"type":"choice","id":"scheme","label":"Proxy type","value":"https","options":[
                    {"value":"socks5","label":"SOCKS5"},
                    {"value":"http","label":"HTTP"},
                    {"value":"https","label":"HTTPS"}
                ]},
                {"type":"text","id":"password","label":"Password","value":"","display":"••••••••","secret":true,"max":128},
                {"type":"button","id":"clear_auth","label":"Clear credentials","danger":true,"confirm":"Remove?"},
                {"type":"slider","id":"future","label":"ignored"},
                {"type":"info","label":"Version","value":"0.1.0"}
            ],"refresh":3}"#,
        )
        .unwrap();
        assert_eq!(page.refresh, 3.0);
        assert_eq!(page.rows.len(), 7, "the unknown row is left out");
        assert_eq!(
            page.rows[3],
            Row::Choice {
                id: "scheme".into(),
                label: "Proxy type".into(),
                value: "https".into(),
                options: vec![
                    ChoiceOption { value: "socks5".into(), label: "SOCKS5".into() },
                    ChoiceOption { value: "http".into(), label: "HTTP".into() },
                    ChoiceOption { value: "https".into(), label: "HTTPS".into() },
                ],
            }
        );
        assert_eq!(
            page.rows[4],
            Row::Text {
                id: "password".into(),
                label: "Password".into(),
                value: String::new(),
                display: "••••••••".into(),
                secret: true,
                max: 128,
            }
        );
        assert!(!page.rows[0].focusable() && page.rows[3].focusable() && page.rows[6].focusable());
    }

    #[test]
    fn action_set_delivers_values_over_stdin_not_argv() {
        let a = Action::Set("password".into(), "super-secret".into());
        assert_eq!(a.args(), vec!["set-stdin", "password"]);
        assert!(!a.args().contains(&"super-secret"));
        assert_eq!(a.stdin(), Some("super-secret"));

        let p = Action::Press("test".into());
        assert_eq!(p.args(), vec!["press", "test"]);
        assert_eq!(p.stdin(), None);
    }

    #[test]
    fn refuses_what_it_cannot_show() {
        assert!(Page::parse("nope").is_err());
        assert!(Page::parse(r#"{"rows":[{"type":"toggle","label":"x"}]}"#).is_err());
        assert!(Page::parse(r#"{"rows":[{"type":"choice","id":"c","label":"x","options":[]}]}"#).is_err());
        assert_eq!(Page::parse(r#"{"rows":[],"refresh":0}"#).unwrap().refresh, 1.0);
        assert_eq!(Page::parse(r#"{"rows":[]}"#).unwrap().refresh, 5.0);
    }
}
