//! A minimal JSON writer: the driver's statistics and the CLI's listings are the only JSON this
//! project produces, which does not justify a dependency.

/// Writes one JSON document into a `String`, indented by two spaces. The caller keeps the
/// structure balanced; keys and values are escaped here.
pub struct JsonWriter {
    out: String,
    /// One entry per open container: whether it already holds an element.
    open: Vec<bool>,
    /// One line, no indentation (a line of a line-oriented protocol).
    compact: bool,
}

impl Default for JsonWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonWriter {
    pub fn new() -> Self {
        JsonWriter { out: String::new(), open: Vec::new(), compact: false }
    }

    /// A writer of one line without indentation (strings escape their line breaks).
    pub fn compact() -> Self {
        JsonWriter { out: String::new(), open: Vec::new(), compact: true }
    }

    /// The finished document, with a trailing newline.
    pub fn finish(mut self) -> String {
        debug_assert!(self.open.is_empty(), "unbalanced JSON document");
        self.out.push('\n');
        self.out
    }

    /// The document so far, without a trailing newline (a compact writer's line).
    pub fn into_line(self) -> String {
        debug_assert!(self.open.is_empty(), "unbalanced JSON document");
        self.out
    }

    /// A value already written as JSON (compact when this writer is), as a field.
    pub fn raw_field(&mut self, key: &str, json: &str) {
        self.key(key);
        self.out.push_str(json.trim_end());
    }

    /// Pre-serialized `"key":val,...` object fields appended directly into the current object.
    pub fn raw_fields(&mut self, fields_json: &str) {
        if fields_json.is_empty() {
            return;
        }
        self.element();
        self.out.push_str(fields_json);
    }

    /// A value already written as JSON, as an element of an array.
    pub fn raw_element(&mut self, json: &str) {
        self.element();
        self.out.push_str(json.trim_end());
    }

    /// A signed number field.
    pub fn i64_field(&mut self, key: &str, value: i64) {
        self.key(key);
        self.out.push_str(&value.to_string());
    }

    fn element(&mut self) {
        if let Some(has_elements) = self.open.last_mut() {
            if *has_elements {
                self.out.push(',');
            }
            *has_elements = true;
            self.newline();
        }
    }

    fn newline(&mut self) {
        if self.compact {
            return;
        }
        self.out.push('\n');
        for _ in 0..self.open.len() {
            self.out.push_str("  ");
        }
    }

    fn key(&mut self, key: &str) {
        self.element();
        escape(key, &mut self.out);
        self.out.push_str(if self.compact { ":" } else { ": " });
    }

    fn close(&mut self, bracket: char) {
        let had_elements = self.open.pop().unwrap_or(false);
        if had_elements {
            self.newline();
        }
        self.out.push(bracket);
    }

    /// Starts the top-level object or an object inside an array.
    pub fn begin_object(&mut self) {
        self.element();
        self.out.push('{');
        self.open.push(false);
    }

    pub fn end_object(&mut self) {
        self.close('}');
    }

    /// Starts an array inside an array (or at the top level).
    pub fn begin_array(&mut self) {
        self.element();
        self.out.push('[');
        self.open.push(false);
    }

    pub fn end_array(&mut self) {
        self.close(']');
    }

    pub fn object_field(&mut self, key: &str) {
        self.key(key);
        self.out.push('{');
        self.open.push(false);
    }

    pub fn array_field(&mut self, key: &str) {
        self.key(key);
        self.out.push('[');
        self.open.push(false);
    }

    pub fn str_field(&mut self, key: &str, value: &str) {
        self.key(key);
        escape(value, &mut self.out);
    }

    pub fn u64_field(&mut self, key: &str, value: u64) {
        self.key(key);
        self.out.push_str(&value.to_string());
    }

    /// A finite number with the given count of decimals; `null` for NaN and infinities.
    pub fn f64_field(&mut self, key: &str, value: f64, decimals: usize) {
        self.key(key);
        if value.is_finite() {
            self.out.push_str(&format!("{value:.decimals$}"));
        } else {
            self.out.push_str("null");
        }
    }

    pub fn bool_field(&mut self, key: &str, value: bool) {
        self.key(key);
        self.out.push_str(if value { "true" } else { "false" });
    }

    pub fn null_field(&mut self, key: &str) {
        self.key(key);
        self.out.push_str("null");
    }

    /// A string element of an array.
    pub fn str_element(&mut self, value: &str) {
        self.element();
        escape(value, &mut self.out);
    }

    /// A number element of an array.
    pub fn u64_element(&mut self, value: u64) {
        self.element();
        self.out.push_str(&value.to_string());
    }
}

/// Appends `text` as a JSON string literal.
pub fn escape(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_document() {
        let mut json = JsonWriter::new();
        json.begin_object();
        json.str_field("name", "a\"b\\c\n\u{1}");
        json.u64_field("count", 3);
        json.f64_field("rate", 1.25, 1);
        json.f64_field("bad", f64::NAN, 1);
        json.bool_field("ok", true);
        json.null_field("none");
        json.object_field("empty");
        json.end_object();
        json.array_field("list");
        json.str_element("x");
        json.begin_object();
        json.u64_field("n", 1);
        json.end_object();
        json.end_array();
        json.end_object();
        let text = json.finish();
        let expected = "{\n  \"name\": \"a\\\"b\\\\c\\n\\u0001\",\n  \"count\": 3,\n  \"rate\": 1.2,\n  \
                        \"bad\": null,\n  \"ok\": true,\n  \"none\": null,\n  \"empty\": {},\n  \"list\": [\n    \
                        \"x\",\n    {\n      \"n\": 1\n    }\n  ]\n}\n";
        assert_eq!(text, expected);
    }
}
