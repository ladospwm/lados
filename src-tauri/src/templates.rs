//! The built-in entry-template catalogue.
//!
//! Templates are data, not code: a JSON file embedded at compile time, so the app
//! stays offline-first. A template is only a preset used when creating an entry;
//! editing it never rewrites entries that already exist. User-created templates
//! live in the vault instead (see `models::UserTemplate`).

use std::sync::OnceLock;

use crate::models::TemplateDefinition;

const SOURCE: &str = include_str!("../templates.json");

static CATALOG: OnceLock<Vec<TemplateDefinition>> = OnceLock::new();

/// The built-in templates. Parsed once; the file is part of the binary.
pub fn catalog() -> &'static [TemplateDefinition] {
    CATALOG.get_or_init(|| serde_json::from_str(SOURCE).expect("templates.json must be valid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_is_well_formed() {
        let templates = catalog();
        assert!(templates.len() >= 10, "expected a useful catalogue");

        let mut ids = std::collections::HashSet::new();
        for template in templates {
            assert!(!template.id.is_empty());
            assert!(ids.insert(template.id.clone()), "duplicate id: {}", template.id);
            for field in &template.fields {
                assert!(!field.key.is_empty(), "{} has a field without key", template.id);
                assert!(!field.label.is_empty(), "{} has a field without label", template.id);
            }
        }

        let login = templates.iter().find(|t| t.id == "login").expect("login template");
        assert!(login.fields.is_empty(), "login uses the canonical fields");
        assert!(login.canonical.contains(&"username".to_string()));
    }
}