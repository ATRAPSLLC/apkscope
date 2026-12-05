//! Which attribute values name a declaration.
//!
//! A manifest and a layout state names in some attributes: a class, a
//! package, a permission or permission group, a provider authority, a
//! process or task, an account type, a feature, an intent filter's action
//! or category. Such a value is an identifier the platform looks up, never
//! text a person reads and never a location, however its dots read
//! (`com.example.app` is a package, not a host). Every other string an
//! attribute holds (a label, a meta-data value, an intent filter's host,
//! scheme or path) is text.

use crate::manifest::attrs::attr;

/// The framework attributes, by resource id, whose string value names a
/// declaration.
pub static ATTRIBUTES: [u32; 33] = [
    attr::NAME,
    attr::MANAGE_SPACE_ACTIVITY,
    attr::PERMISSION,
    attr::READ_PERMISSION,
    attr::WRITE_PERMISSION,
    attr::PERMISSION_GROUP,
    attr::SHARED_USER_ID,
    attr::PROCESS,
    attr::TASK_AFFINITY,
    attr::AUTHORITIES,
    attr::TARGET_PACKAGE,
    attr::TARGET_ACTIVITY,
    attr::BACKUP_AGENT,
    attr::PARENT_ACTIVITY_NAME,
    attr::RESTRICTED_ACCOUNT_TYPE,
    attr::REQUIRED_ACCOUNT_TYPE,
    attr::TARGET_NAME,
    attr::SPLIT_NAME,
    attr::CLASS_LOADER,
    attr::REQUIRED_SYSTEM_PROPERTY_NAME,
    attr::REQUIRED_FEATURE,
    attr::REQUIRED_NOT_FEATURE,
    attr::APP_COMPONENT_FACTORY,
    attr::ZYGOTE_PRELOAD_NAME,
    attr::TARGET_PROCESSES,
    attr::MIME_GROUP,
    attr::BACKGROUND_PERMISSION,
    attr::BACKUP_AGENT_PROCESS,
    attr::ZYGOTE_PRELOAD_NATIVE_LIB,
    attr::ZYGOTE_PRELOAD_NATIVE_FUNC,
    attr::ATTRIBUTION_TAGS,
    attr::REQUIRED_SPLIT_TYPES,
    attr::SPLIT_TYPES,
];

/// The attributes the platform reads by name, with no resource id, whose
/// value names a declaration: the manifest's package and split names
/// (`ApkLiteParseUtils`) and a view's or fragment's class (`LayoutInflater`).
pub static UNRESOLVED: [&str; 4] = ["package", "split", "configForSplit", "class"];

/// Returns whether an attribute with `resource_id` (as the document's
/// resource map gives it) and `name` holds a declaration's name: a
/// framework attribute of [`ATTRIBUTES`], or one without an id named in
/// [`UNRESOLVED`].
#[must_use]
pub fn is_declaration(resource_id: Option<u32>, name: &str) -> bool {
    match resource_id {
        Some(id) => ATTRIBUTES.contains(&id),
        None => UNRESOLVED.contains(&name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_text() {
        assert!(is_declaration(Some(attr::NAME), "name"));
        assert!(is_declaration(Some(attr::AUTHORITIES), "authorities"));
        assert!(is_declaration(None, "package"));
        assert!(!is_declaration(Some(attr::HOST), "host"));
        assert!(!is_declaration(Some(attr::LABEL), "label"));
        assert!(!is_declaration(Some(attr::VALUE), "value"));
        assert!(!is_declaration(None, "name"));
        // An app's own attribute is not the framework's.
        assert!(!is_declaration(Some(0x7f01_0003), "name"));
    }
}
