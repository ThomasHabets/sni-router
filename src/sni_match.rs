//! Match client-supplied SNI against routing rules, the way DNS compares names.

use anyhow::Result;

/// Canonical form of a hostname: lowercase, and without the root dot.
///
/// Otherwise e.g. `ADMIN.example.com` could dodge the ACL of the rule for
/// `admin.example.com`, while the backend treats them as the same name.
pub(crate) fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Compile a routing regex that must match the entire hostname.
///
/// Case is ignored, so that patterns containing uppercase match normalized
/// names.
pub(crate) fn compile_full_match(pattern: &str) -> Result<regex::Regex> {
    let build = |pattern: &str| {
        regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
    };
    // Validate before wrapping so the pattern cannot close the added group.
    build(pattern)?;
    Ok(build(&format!(r"\A(?:{pattern})\z")).or_else(|_| {
        // A trailing free-spacing comment can swallow the closing group.
        build(&format!("\\A(?:{pattern}\n)\\z"))
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_names_match_the_same_rules() -> Result<()> {
        for pattern in ["admin[.]example", "Admin[.]EXAMPLE"] {
            let re = compile_full_match(pattern)?;
            for name in ["admin.example", "ADMIN.example", "aDmIn.Example."] {
                assert_eq!(normalize(name), "admin.example");
                assert!(re.is_match(&normalize(name)), "{pattern} {name}");
            }
            for name in ["admin.example..", ".admin.example", "xadmin.example"] {
                assert!(!re.is_match(&normalize(name)), "{pattern} {name}");
            }
        }
        assert_eq!(normalize("."), "");
        Ok(())
    }
}
