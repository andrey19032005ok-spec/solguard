//! Dependency-free VSIX packaging.
//!
//! A VSIX is a ZIP with `[Content_Types].xml`, `extension.vsixmanifest` and
//! the extension payload under `extension/`. We write stored (uncompressed)
//! ZIP entries directly so packaging does not need Node.js, npm, `vsce` or a
//! compression crate.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::Value;

const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="vsixmanifest" ContentType="text/xml"/>
  <Default Extension="xml" ContentType="text/xml"/>
  <Default Extension="json" ContentType="application/json"/>
  <Default Extension="js" ContentType="application/javascript"/>
  <Default Extension="md" ContentType="text/markdown"/>
</Types>
"#;

/// Builds `solguard-<version>.vsix` from the extension directory.
pub fn package(source: &Path, output: Option<&Path>) -> Result<PathBuf> {
    let package_path = source.join("package.json");
    let package_text = fs::read_to_string(&package_path)
        .with_context(|| format!("cannot read '{}'", package_path.display()))?;
    let package: Value = serde_json::from_str(&package_text)
        .with_context(|| format!("invalid JSON in '{}'", package_path.display()))?;

    let name = package
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("solguard-vscode");
    let version = package
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let publisher = package
        .get("publisher")
        .and_then(Value::as_str)
        .unwrap_or("solguard");
    let display_name = package
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("SolGuard");
    let description = package
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("SolGuard Solidity security diagnostics");
    let engine = package
        .pointer("/engines/vscode")
        .and_then(Value::as_str)
        .unwrap_or("^1.80.0");
    let categories = package
        .get("categories")
        .and_then(Value::as_array)
        .map(|categories| {
            categories
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| "Linters".to_owned());

    let output = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(format!("solguard-{version}.vsix")));
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create '{}'", parent.display()))?;
    }

    let extension_js = fs::read(source.join("extension.js"))
        .with_context(|| format!("cannot read '{}'", source.join("extension.js").display()))?;
    let extension_readme = fs::read(source.join("README.md")).unwrap_or_default();

    let manifest = manifest(
        name,
        version,
        publisher,
        display_name,
        description,
        engine,
        &categories,
    );
    let entries = vec![
        ("[Content_Types].xml", CONTENT_TYPES.as_bytes().to_vec()),
        ("extension.vsixmanifest", manifest.into_bytes()),
        ("extension/package.json", package_text.into_bytes()),
        ("extension/extension.js", extension_js),
        ("extension/README.md", extension_readme),
    ];
    write_zip(&output, &entries)?;
    Ok(output)
}

fn manifest(
    id: &str,
    version: &str,
    publisher: &str,
    display_name: &str,
    description: &str,
    engine: &str,
    categories: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="{}" Version="{}" Publisher="{}" />
    <DisplayName>{}</DisplayName>
    <Description xml:space="preserve">{}</Description>
    <Categories>{}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{}" />
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />
  </Assets>
</PackageManifest>
"#,
        xml_escape(id),
        xml_escape(version),
        xml_escape(publisher),
        xml_escape(display_name),
        xml_escape(description),
        xml_escape(categories),
        xml_escape(engine),
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

struct ZipEntry {
    name: Vec<u8>,
    data: Vec<u8>,
    crc: u32,
    offset: u32,
}

fn write_zip(path: &Path, entries: &[(&str, Vec<u8>)]) -> Result<()> {
    if entries.len() > u16::MAX as usize {
        bail!("too many files for a VSIX archive");
    }
    let mut output = Vec::new();
    let mut directory = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes().to_vec();
        if name_bytes.len() > u16::MAX as usize || data.len() > u32::MAX as usize {
            bail!("VSIX entry '{}' is too large", name);
        }
        let crc = crc32(data);
        let offset = output.len() as u32;

        write_u32(&mut output, 0x0403_4b50); // local file header
        write_u16(&mut output, 20); // version needed
        write_u16(&mut output, 0); // flags
        write_u16(&mut output, 0); // stored
        write_u16(&mut output, 0); // time
        write_u16(&mut output, 0x0021); // 1980-01-01
        write_u32(&mut output, crc);
        write_u32(&mut output, data.len() as u32);
        write_u32(&mut output, data.len() as u32);
        write_u16(&mut output, name_bytes.len() as u16);
        write_u16(&mut output, 0); // extra length
        output.extend_from_slice(&name_bytes);
        output.extend_from_slice(data);

        directory.push(ZipEntry {
            name: name_bytes,
            data: data.clone(),
            crc,
            offset,
        });
    }

    let directory_offset = output.len() as u32;
    for entry in &directory {
        write_u32(&mut output, 0x0201_4b50); // central directory header
        write_u16(&mut output, 20); // version made by
        write_u16(&mut output, 20); // version needed
        write_u16(&mut output, 0); // flags
        write_u16(&mut output, 0); // stored
        write_u16(&mut output, 0); // time
        write_u16(&mut output, 0x0021); // date
        write_u32(&mut output, entry.crc);
        write_u32(&mut output, entry.data.len() as u32);
        write_u32(&mut output, entry.data.len() as u32);
        write_u16(&mut output, entry.name.len() as u16);
        write_u16(&mut output, 0); // extra
        write_u16(&mut output, 0); // comment
        write_u16(&mut output, 0); // disk
        write_u16(&mut output, 0); // internal attributes
        write_u32(&mut output, 0); // external attributes
        write_u32(&mut output, entry.offset);
        output.extend_from_slice(&entry.name);
    }
    let directory_size = output.len() as u32 - directory_offset;

    write_u32(&mut output, 0x0605_4b50); // end of central directory
    write_u16(&mut output, 0);
    write_u16(&mut output, 0);
    write_u16(&mut output, directory.len() as u16);
    write_u16(&mut output, directory.len() as u16);
    write_u32(&mut output, directory_size);
    write_u32(&mut output, directory_offset);
    write_u16(&mut output, 0);

    fs::write(path, output).with_context(|| format!("cannot write '{}'", path.display()))?;
    Ok(())
}

fn write_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn write_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::package;

    #[test]
    fn builds_a_vsix_zip_with_manifest_and_payload() {
        let dir = std::env::temp_dir().join(format!(
            "solguard-vsix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let source = dir.join("extension");
        fs::create_dir_all(&source).expect("extension dir");
        fs::write(
            source.join("package.json"),
            r#"{"name":"solguard-vscode","version":"0.3.0","publisher":"solguard","displayName":"SolGuard","description":"test","categories":["Linters"],"engines":{"vscode":"^1.80.0"}}"#,
        )
        .expect("package json");
        fs::write(source.join("extension.js"), "module.exports = {};\n").expect("extension");
        fs::write(source.join("README.md"), "# SolGuard\n").expect("readme");
        let output = dir.join("solguard-0.3.0.vsix");

        let path = package(&source, Some(&output)).expect("package vsix");
        let bytes = fs::read(path).expect("read vsix");
        assert!(bytes.starts_with(b"PK\x03\x04"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("[Content_Types].xml"));
        assert!(text.contains("extension.vsixmanifest"));
        assert!(text.contains("extension/package.json"));
        assert!(text.contains("solguard-0.3.0.vsix") || text.contains("solguard"));

        let _ = fs::remove_dir_all(&dir);
    }
}
