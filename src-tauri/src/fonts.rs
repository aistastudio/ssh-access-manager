//! Системный каталог и локальная загрузка выбранного шрифта в WebKit.
use ssh_access_core::{settings::valid_font_family, CoreError, Result};

#[derive(serde::Serialize)]
pub struct FontFamily {
    name: String,
    monospace: bool,
}

#[tauri::command]
pub async fn terminal_fonts() -> Result<Vec<FontFamily>> {
    crate::blocking(|| {
        let names =
            families().ok_or_else(|| CoreError::io("Не удалось получить системные шрифты."))?;
        Ok(clean(names))
    })
    .await
}

fn clean(mut names: Vec<FontFamily>) -> Vec<FontFamily> {
    names.retain(|f| valid_font_family(&f.name));
    names.sort_by_cached_key(|f| f.name.to_lowercase());
    names.dedup_by(|a, b| a.name.to_lowercase() == b.name.to_lowercase());
    names
}

#[cfg(target_os = "macos")]
fn families() -> Option<Vec<FontFamily>> {
    use core_foundation::number::CFNumber;
    use core_text::{
        font_collection,
        font_descriptor::{kCTFontSymbolicTrait, SymbolicTraitAccessors},
    };
    let descriptors = font_collection::create_for_all_families().get_descriptors()?;
    let mut families = std::collections::BTreeMap::new();
    for d in descriptors.iter() {
        let name = d.family_name();
        // The trait key is a constant exported by Core Text.
        let flags = d
            .traits()
            .find(unsafe { kCTFontSymbolicTrait })
            .and_then(|v| v.downcast::<CFNumber>())
            .and_then(|n| n.to_i64())
            .unwrap_or_default() as u32;
        *families.entry(name).or_insert(false) |= flags.is_monospace();
    }
    Some(
        families
            .into_iter()
            .map(|(name, monospace)| FontFamily { name, monospace })
            .collect(),
    )
}

// WebKit может скрывать пользовательские шрифты при выборе по CSS-имени.
// Клиент передаёт только имя семейства. Путь берём исключительно из Core Text.
#[cfg(target_os = "macos")]
fn face_bytes(family: &str) -> Option<Vec<u8>> {
    use core_text::{font, font_collection, font_descriptor::SymbolicTraitAccessors};
    use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt};
    if !valid_font_family(family) {
        return None;
    }
    let faces = font_collection::create_for_family(family)?.get_descriptors()?;
    let face = faces
        .iter()
        .filter(|f| f.family_name() == family)
        .min_by_key(|f| {
            let ct = font::new_from_descriptor(f, 16.0);
            let flags = ct.symbolic_traits();
            (
                flags.is_italic(),
                flags.is_bold(),
                !matches!(f.style_name().as_str(), "Regular" | "Normal" | "Book"),
            )
        })?;
    let path = face.font_path()?;
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    if !matches!(ext.as_str(), "ttf" | "otf") {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    const MAX: u64 = 32 * 1024 * 1024;
    if !meta.is_file() || meta.len() > MAX {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > MAX as usize
        || !(bytes.starts_with(b"\0\x01\0\0")
            || bytes.starts_with(b"OTTO")
            || bytes.starts_with(b"true"))
    {
        return None;
    }
    // Не отдаём чужие данные из файла, который мог измениться после регистрации.
    let actual = font::new_from_buffer(&bytes).ok()?;
    (actual.family_name() == family).then_some(bytes)
}

#[tauri::command]
pub async fn terminal_font_face(family: String) -> Result<tauri::ipc::Response> {
    #[cfg(target_os = "macos")]
    return crate::blocking(move || {
        face_bytes(&family)
            .map(tauri::ipc::Response::new)
            .ok_or_else(|| CoreError::invalid("Не удалось загрузить выбранный шрифт."))
    })
    .await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = family;
        Err(CoreError::invalid("Шрифт недоступен."))
    }
}

#[cfg(windows)]
fn families() -> Option<Vec<FontFamily>> {
    use windows::{
        core::{w, Interface},
        Win32::Graphics::DirectWrite::*,
    };

    // DirectWrite keeps all COM objects local to this worker. Buffer lengths
    // are in UTF-16 code units, with one additional unit for the terminator.
    unsafe {
        let factory: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED).ok()?;
        let mut collection = None;
        factory
            .GetSystemFontCollection(&mut collection, true)
            .ok()?;
        let collection = collection?;
        let mut result = Vec::new();
        for n in 0..collection.GetFontFamilyCount() {
            let Ok(family) = collection.GetFontFamily(n) else {
                continue;
            };
            let Ok(names) = family.GetFamilyNames() else {
                continue;
            };
            let mut index = 0;
            let mut found = Default::default();
            if names
                .FindLocaleName(w!("en-us"), &mut index, &mut found)
                .is_err()
                || !found.as_bool()
            {
                index = 0;
            }
            let Ok(len) = names.GetStringLength(index) else {
                continue;
            };
            if len > 512 {
                continue;
            }
            let mut buffer = vec![0; len as usize + 1];
            if names.GetString(index, &mut buffer).is_ok() {
                let monospace = family
                    .GetFirstMatchingFont(
                        DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_FONT_STRETCH_NORMAL,
                        DWRITE_FONT_STYLE_NORMAL,
                    )
                    .and_then(|face| face.cast::<IDWriteFont1>())
                    .is_ok_and(|face| face.IsMonospacedFont().as_bool());
                result.push(FontFamily {
                    name: String::from_utf16_lossy(&buffer[..len as usize]),
                    monospace,
                });
            }
        }
        Some(result)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn families() -> Option<Vec<FontFamily>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_hidden_names_and_duplicate_families() {
        let names = [
            "Times",
            ".System",
            "@Vertical",
            "0xProto Nerd Font Mono",
            "TIMES",
            "",
        ];
        assert_eq!(
            clean(
                names
                    .into_iter()
                    .map(|name| FontFamily {
                        name: name.into(),
                        monospace: false
                    })
                    .collect()
            )
            .into_iter()
            .map(|f| f.name)
            .collect::<Vec<_>>(),
            ["0xProto Nerd Font Mono", "Times"]
        );
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn native_catalog_contains_installed_fonts() {
        let families = terminal_fonts().await.unwrap();
        assert!(!families.is_empty());
        if let Ok(expected) = std::env::var("TEST_FONT_FAMILY") {
            assert!(
                families.iter().any(|f| f.name == expected && f.monospace),
                "Missing monospace {expected}"
            );
            #[cfg(target_os = "macos")]
            assert!(face_bytes(&expected).is_some(), "Loading {expected} failed");
        }
    }
}
