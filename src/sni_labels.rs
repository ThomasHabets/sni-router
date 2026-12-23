//! Bound the number and size of client-supplied SNI metric labels.

use std::collections::HashSet;

const MAX_LABELS: usize = 1024;
const MAX_LABEL_BYTES: usize = 255;
const OTHER: &str = "<other>";

/// Names already used as labels. Metric series are never freed, so neither are
/// these.
#[derive(Default)]
pub(crate) struct SniLabels(HashSet<String>);

impl SniLabels {
    /// Return `name` if it may be used as a label, or else `<other>`.
    pub(crate) fn label<'a>(&mut self, name: &'a str) -> &'a str {
        if self.0.contains(name) {
            return name;
        }
        if name.len() > MAX_LABEL_BYTES || self.0.len() >= MAX_LABELS {
            return OTHER;
        }
        self.0.insert(name.to_owned());
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_bounded_in_number_and_size() {
        let mut labels = SniLabels::default();
        assert_eq!(labels.label(&"x".repeat(MAX_LABEL_BYTES + 1)), OTHER);
        let longest = "x".repeat(MAX_LABEL_BYTES);
        assert_eq!(labels.label(&longest), longest);
        for n in 1..MAX_LABELS {
            let name = format!("{n}.example");
            assert_eq!(labels.label(&name), name);
        }
        assert_eq!(labels.label("new.example"), OTHER);
        assert_eq!(labels.label("1.example"), "1.example");
        assert_eq!(labels.0.len(), MAX_LABELS);
    }
}
