//! Stage 10.3: keep crates.io metadata complete and publishable.

use std::path::Path;

#[test]
fn cargo_manifest_has_crates_io_metadata() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest_path).expect("read Cargo.toml");
    let manifest: toml::Value = toml::from_str(&text).expect("parse Cargo.toml");
    let package = manifest["package"].as_table().expect("package table");

    assert_eq!(package["license"].as_str(), Some("MIT"));
    assert_eq!(
        package["repository"].as_str(),
        Some("https://github.com/andrey19032005ok-spec/solguard")
    );
    assert!(package["homepage"].as_str().is_some_and(
        |homepage| homepage.starts_with("https://github.com/andrey19032005ok-spec/solguard")
    ));
    assert!(!package["description"].as_str().unwrap_or("").is_empty());

    let keywords = package["keywords"].as_array().expect("keywords");
    assert_eq!(keywords.len(), 5);
    for expected in [
        "solidity",
        "security",
        "static-analysis",
        "ethereum",
        "audit",
    ] {
        assert!(
            keywords
                .iter()
                .any(|keyword| keyword.as_str() == Some(expected)),
            "missing keyword {expected}"
        );
    }

    let categories = package["categories"].as_array().expect("categories");
    for expected in ["command-line-utilities", "development-tools"] {
        assert!(
            categories
                .iter()
                .any(|category| category.as_str() == Some(expected)),
            "missing category {expected}"
        );
    }

    let exclude = package["exclude"].as_array().expect("exclude");
    for expected in ["editors/", "examples/", "tests/"] {
        assert!(
            exclude
                .iter()
                .any(|pattern| pattern.as_str() == Some(expected)),
            "missing exclude {expected}"
        );
    }

    assert!(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("LICENSE")
            .is_file(),
        "MIT LICENSE file is required for crates.io"
    );
}
