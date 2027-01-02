use std::path::PathBuf;

pub fn scratch(name: &str) -> PathBuf {
    static BASE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let base = BASE.get_or_init(|| {
        let base = omgs::platform::temp_root()
            .unwrap()
            .join(format!("omgs-private-fixtures-{}", crate::common::suffix()));
        omgs::platform::create_private_tree(&base).unwrap();
        base
    });
    let dir = base.join(format!("omgs-{name}-{}", crate::common::suffix()));
    omgs::platform::create_private_dir_new(&dir).unwrap();
    dir
}
