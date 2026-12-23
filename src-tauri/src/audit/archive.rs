//! Per-target report history. Recompute a selected comparison in an isolated
//! snapshot so that no historical read advances the live baselines.
use super::{
    fingerprint, stale, sudo_policy::SudoPolicy, valid_checked_ms, valid_report_shape,
    validate_report, vault, AuditView, Audits, CoreError, Ordering, Report, Result, ServerProfile,
    Snapshot, Target,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};

const LIMIT: usize = 20;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) checked_ms: u64,
    report: Report,
    #[serde(deserialize_with = "super::required")]
    scan_key: Option<String>,
    #[serde(skip, default = "from_disk")]
    pub(super) stored: bool,
}
fn from_disk() -> bool {
    true
}

#[derive(Serialize)]
pub(super) struct Summary {
    checked_ms: u64,
    sudo_policy: Option<SudoPolicy>,
    has_policy: bool,
    uid: u32,
}

pub(super) fn valid_shape(snapshot: &Value, enabled: bool) -> bool {
    snapshot
        .get("scan_key")
        .map_or(true, |v| enabled && v.is_string())
        && snapshot.get("history").map_or(true, |v| {
            enabled
                && v.as_array().is_some_and(|items| {
                    !items.is_empty()
                        && items
                            .iter()
                            .all(|e| e.is_object() && valid_report_shape(&e["report"]))
                })
        })
}

fn sudo(report: &Report) -> bool {
    matches!(
        report.sudo_policy,
        Some(SudoPolicy::Ok | SudoPolicy::Manual)
    )
}

impl Snapshot {
    pub(super) fn has_archive(&self) -> bool {
        !self.history.is_empty() || self.scan_key.is_some()
    }
    pub(super) fn valid_history(&self, t: &Target) -> bool {
        let mut seen = BTreeSet::new();
        if let Some(latest) = &self.latest {
            seen.insert(latest.checked_ms);
        }
        self.history.len() < LIMIT
            && self.scan_key.as_deref().map_or(true, fingerprint)
            && self.history.iter().all(|entry| {
                valid_checked_ms(entry.checked_ms)
                    && seen.insert(entry.checked_ms)
                    && entry.scan_key.as_deref().map_or(true, fingerprint)
                    && validate_report(&entry.report, &t.user).is_ok()
            })
    }
    // Oldest first, regardless of the local wall clock.
    pub(super) fn evictable(&self) -> Option<usize> {
        let protected = if self.latest.as_ref().is_some_and(|a| sudo(&a.report)) {
            None
        } else {
            self.history.iter().rposition(|e| sudo(&e.report))
        };
        (0..self.history.len()).find(|&i| Some(i) != protected)
    }
    pub(super) fn append(&mut self, report: Report, mut now: u64, key: Option<String>) {
        if let Some(old) = &self.latest {
            self.history.push(Entry {
                checked_ms: old.checked_ms,
                report: old.report.clone(),
                scan_key: self.scan_key.take(),
                stored: old.stored,
            });
        }
        while self.history.iter().any(|e| e.checked_ms == now) {
            now += 1;
        }
        self.record(report, now);
        self.scan_key = key;
        if self.history.len() >= LIMIT {
            self.history
                .remove(self.evictable().expect("only one protected entry"));
        }
    }
    pub(super) fn view(&self, profile_key_fingerprint: Option<String>) -> Option<AuditView> {
        Some(AuditView {
            audit: self.latest.clone()?,
            profile_key_fingerprint,
            history: self
                .history
                .iter()
                .rev()
                .map(|e| Summary {
                    checked_ms: e.checked_ms,
                    sudo_policy: e.report.sudo_policy,
                    has_policy: e.report.policy.is_some(),
                    uid: e.report.uid,
                })
                .collect(),
        })
    }
    fn select(&self, checked: u64, before: Option<u64>) -> Result<Selection> {
        let latest = self.latest.as_ref().ok_or_else(stale)?;
        let (index, current) = if checked == latest.checked_ms {
            (
                self.history.len(),
                Entry {
                    checked_ms: checked,
                    report: latest.report.clone(),
                    scan_key: self.scan_key.clone(),
                    stored: latest.stored,
                },
            )
        } else {
            let (index, e) = self
                .history
                .iter()
                .enumerate()
                .find(|(_, e)| e.checked_ms == checked)
                .ok_or_else(stale)?;
            (index, e.clone())
        };
        let previous = before
            .map(|ms| {
                self.history[..index]
                    .iter()
                    .find(|e| e.checked_ms == ms)
                    .cloned()
                    .ok_or_else(stale)
            })
            .transpose()?;
        let mut pair = Snapshot::default();
        if let Some(old) = &previous {
            pair.record(old.report.clone(), old.checked_ms);
        }
        let mut audit = pair.record(current.report, current.checked_ms);
        audit.stored = current.stored;
        Ok(Selection {
            previous,
            selected: AuditView {
                audit,
                profile_key_fingerprint: current.scan_key,
                history: vec![],
            },
        })
    }
}

#[derive(Serialize)]
pub struct Selection {
    previous: Option<Entry>,
    selected: AuditView,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Json,
    Markdown,
}

#[derive(Serialize)]
pub struct Preview {
    text: String,
    revision: String,
}

// The input is only the finite, validated report schema. Use the same
// replacement for repeated values across both observations and the delta.
fn anonymize(
    data: &mut Value,
    field: &str,
    aliases: &mut std::collections::HashMap<String, String>,
) {
    match data {
        Value::Object(map) => {
            let group_delta = map.contains_key("previous_gid_zero");
            let endpoint = map.contains_key("tty") || map.contains_key("time_us");
            for (key, value) in map {
                let name = match key.as_str() {
                    "source" if endpoint => "address",
                    "added" | "removed" if group_delta => "groups",
                    _ => key,
                };
                anonymize(value, name, aliases);
            }
        }
        Value::Array(values) => {
            for v in values {
                anonymize(v, field, aliases);
            }
        }
        Value::String(value) => {
            let category = match field {
                "host" | "address" => "host",
                "user" | "name" => "user",
                "primary_group" | "groups" => "group",
                "home" | "path" | "shell" | "tty" => "path",
                "id" | "context_id" => "id",
                "pin"
                | "fingerprint"
                | "scan_key"
                | "profile_key_fingerprint"
                | "added"
                | "removed" => "key",
                _ => return,
            };
            let next = aliases.len() + 1;
            *value = aliases
                .entry(format!("{category}/{value}"))
                .or_insert_with(|| format!("{category}-{next}"))
                .clone();
        }
        _ => {}
    }
}

fn markdown(data: &Value, json: &str, english: bool) -> String {
    // All dynamic table cells are numbers or closed enums. Indent the
    // complete JSON as a code block, even for paths containing markup.
    let label = |ru: &'static str, en: &'static str| if english { en } else { ru };
    let mut out = String::from(label(
        "# Проверка доступа SSH\n\n",
        "# SSH access audit\n\n",
    ));
    if data["masked"] == true {
        out.push_str(label(
            "Идентификаторы заменены псевдонимами.\n\n",
            "Identifiers have been replaced with aliases.\n\n",
        ));
    }
    out.push_str(label(
        "| Проверка | Время Unix, мс | UID | sudo | PasswordAuthentication | KbdInteractiveAuthentication | Строк ключей |\n",
        "| Audit | Unix time, ms | UID | sudo | PasswordAuthentication | KbdInteractiveAuthentication | Key lines |\n",
    ));
    out.push_str("|---|---|---|---|---|---|---|\n");
    let unavailable = label("нет данных", "no data");
    for (name, entry) in [
        (label("Раньше", "Previous"), &data["previous"]),
        (label("Выбрано", "Selected"), &data["selected"]),
    ] {
        if entry.is_null() {
            continue;
        }
        let r = &entry["report"];
        out.push_str(&format!(
            "| {name} | {} | {} | {} | {} | {} | {} |\n",
            entry["checked_ms"],
            r["uid"],
            r["sudo_policy"].as_str().unwrap_or("—"),
            r["policy"]["password"].as_str().unwrap_or(unavailable),
            r["policy"]["keyboard"].as_str().unwrap_or(unavailable),
            r["keys"].as_array().map_or(0, Vec::len)
        ));
    }
    let selected = &data["selected"];
    if !data["previous"].is_null() {
        out.push_str(label("\n## Сравнение\n\n", "\n## Comparison\n\n"));
        if selected["comparable"] == true {
            out.push_str(&format!(
                "{} · {} {}, {} {}.\n\n",
                label("Основной файл ключей", "Main key file"),
                label("добавлено", "added"),
                selected["added"].as_array().map_or(0, Vec::len),
                label("удалено", "removed"),
                selected["removed"].as_array().map_or(0, Vec::len)
            ));
        } else {
            out.push_str(label(
                "Основные файлы ключей несопоставимы.\n\n",
                "The main key files cannot be compared.\n\n",
            ));
        }
        out.push_str(&format!(
            "{} · {}\n\n",
            label("Сравнение политики", "Policy comparison"),
            selected["comparison"]["policy_status"]
                .as_str()
                .unwrap_or("—")
        ));
        for c in selected["comparison"]["changes"]
            .as_array()
            .into_iter()
            .flatten()
        {
            out.push_str(&format!(
                "- {} · {} → {}\n",
                c["field"].as_str().unwrap_or("—"),
                c["before"].as_str().unwrap_or("—"),
                c["after"].as_str().unwrap_or(unavailable)
            ));
        }
    }
    out.push_str(label("\n## Данные проверки\n\n", "\n## Audit data\n\n"));
    for line in json.lines() {
        out.push_str("    ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn preview(
    target: &Target,
    selection: &Selection,
    format: Format,
    full: bool,
    english: bool,
) -> Result<Preview> {
    let mut data = serde_json::json!({
        "version": 1, "app_version": env!("CARGO_PKG_VERSION"), "masked": !full,
        "target": target, "previous": selection.previous, "selected": selection.selected
    });
    if !full {
        data["target"]
            .as_object_mut()
            .unwrap()
            .remove("created_at_ms");
        anonymize(&mut data, "", &mut Default::default());
    }
    let json = serde_json::to_string_pretty(&data)
        .map_err(|_| CoreError::io("Не удалось подготовить отчёт."))?;
    let text = match format {
        Format::Json => json,
        Format::Markdown => markdown(&data, &json, english),
    };
    Ok(Preview {
        revision: vault::revision(text.as_bytes()),
        text,
    })
}

fn export(
    dir: &Path,
    target: &Target,
    selection: &Selection,
    format: Format,
    full: bool,
    english: bool,
    revision: &str,
) -> Result<String> {
    let result = preview(target, selection, format, full, english)?;
    if revision != result.revision {
        return Err(stale());
    }
    let extension = match format {
        Format::Json => "json",
        Format::Markdown => "md",
    };
    let name = format!(
        "audit-{}-{}.{extension}",
        selection.selected.audit.checked_ms,
        crate::plans::id()
    );
    let path = vault::write_export(dir, &name, result.text.as_bytes())
        .map_err(|_| CoreError::io("Не удалось сохранить файл в каталоге exports."))?;
    Ok(path.display().to_string())
}

impl Audits {
    fn with_selection<T>(
        &self,
        shown: &ServerProfile,
        generation: u64,
        checked: u64,
        before: Option<u64>,
        f: impl FnOnce(&Path, &Target, Selection) -> Result<T>,
    ) -> Result<T> {
        let dir = crate::commands::app_paths().data_dir;
        let mut cache = self.cache_for(generation)?;
        cache.check()?;
        cache.refresh(&dir);
        cache.check()?;
        let target = Target::for_profile(&self.check(shown)?)?;
        let selection = cache
            .snapshot(&target)
            .ok_or_else(stale)?
            .select(checked, before)?;
        cache.check()?;
        f(&dir, &target, selection)
    }
}

#[tauri::command]
pub async fn open_access_report(
    shown: ServerProfile,
    checked: u64,
    before: Option<u64>,
    audits: tauri::State<'_, Audits>,
) -> Result<Selection> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || {
        audits.with_selection(&shown, generation, checked, before, |_, _, s| Ok(s))
    })
    .await
}

#[tauri::command]
pub async fn preview_access_report(
    shown: ServerProfile,
    checked: u64,
    before: Option<u64>,
    format: Format,
    full: bool,
    language: Option<String>,
    audits: tauri::State<'_, Audits>,
) -> Result<Preview> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || {
        audits.with_selection(&shown, generation, checked, before, |_, t, s| {
            preview(t, &s, format, full, language.as_deref() == Some("en"))
        })
    })
    .await
}

#[tauri::command]
pub async fn export_access_report(
    format: Format,
    full: bool,
    revision: String,
    shown: ServerProfile,
    checked: u64,
    before: Option<u64>,
    language: Option<String>,
    audits: tauri::State<'_, Audits>,
) -> Result<String> {
    let audits = audits.inner().clone();
    let generation = audits.generation.load(Ordering::Acquire);
    crate::blocking(move || {
        audits.with_selection(&shown, generation, checked, before, |dir, t, s| {
            export(
                dir,
                t,
                &s,
                format,
                full,
                language.as_deref() == Some("en"),
                &revision,
            )
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::{gap_wire, profile, restricted_wire, wire};
    use serde_json::json;
    use ssh_access_core::keys::fingerprint::fingerprint_of_blob;

    fn extended(kind: &str) -> Report {
        let mut value = restricted_wire(Some(&"a".repeat(64)));
        value["policy"]["keyboard"] = json!("no");
        value["sudo_policy"] = json!(kind);
        serde_json::from_value(value).unwrap()
    }
    #[test]
    fn keeps_last_success_through_rotation_and_refusal() {
        let mut s = Snapshot::default();
        for kind in ["ok", "manual"] {
            s.append(extended(kind), 1, Some(fingerprint_of_blob(b"first")));
            for i in 2..30 {
                s.append(serde_json::from_value(wire()).unwrap(), i, None);
            }
            let mut denied = gap_wire();
            denied["sudo_policy"] = json!("password_required");
            s.append(serde_json::from_value(denied).unwrap(), 30, None);
            assert_eq!(s.history.len(), LIMIT - 1);
            assert_eq!(s.history.iter().filter(|e| sudo(&e.report)).count(), 1);
            let item = &s.history[0];
            assert_eq!(serde_json::to_value(item.report.sudo_policy).unwrap(), kind);
            assert_eq!(
                s.select(item.checked_ms, None)
                    .unwrap()
                    .selected
                    .profile_key_fingerprint,
                item.scan_key
            );
            assert!(s.valid_history(&Target::for_profile(&profile("192.0.2.1")).unwrap()));
        }
    }

    #[test]
    fn pair_uses_only_selected_inputs_and_never_mutates_live_baselines() {
        let mut s = Snapshot::default();
        s.append(extended("ok"), 10, None);
        let mut middle = extended("manual");
        middle.keys.clear();
        s.append(middle, 20, None);
        let mut end = extended("ok");
        end.file_mode = Some("0644".into());
        s.append(end, 30, None);
        let before = serde_json::to_value(&s).unwrap();
        let selection = s.select(30, Some(10)).unwrap();
        let changes = serde_json::to_value(&selection.selected.audit.comparison).unwrap();
        assert_eq!(changes["changes"][0]["field"], "file_mode");
        assert_eq!(changes["changes"][0]["previous_ms"], 10);
        assert!(selection.selected.audit.added.is_empty());
        assert_eq!(
            s.select(30, Some(20)).unwrap().selected.audit.added.len(),
            1
        );
        assert!(s.select(20, Some(30)).is_err());
        assert!(s.select(10, Some(10)).is_err());
        assert!(s.select(11, None).is_err());
        assert_eq!(serde_json::to_value(&s).unwrap(), before);
        let mut partial = extended("ok");
        partial.keys_state = super::super::KeysState::Partial;
        partial.keys.clear();
        s.append(partial, 30, None);
        let pair = s.select(31, Some(10)).unwrap();
        assert!(pair.selected.audit.coverage_lost);
        assert!(pair.selected.audit.removed.is_empty());
    }

    #[test]
    fn masked_preview_matches_saved_bytes_and_cannot_authorize_full_export() {
        let t = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut s = Snapshot::default();
        s.append(extended("manual"), 10, Some(fingerprint_of_blob(b"key-a")));
        s.append(extended("ok"), 20, None);
        let pair = s.select(20, Some(10)).unwrap();
        let masked = preview(&t, &pair, Format::Json, false, false).unwrap();
        for value in [
            "192.0.2.1",
            "2001:db8",
            "tester",
            "SHA256:",
            "wheel",
            "pts/0",
            &"a".repeat(64),
        ] {
            assert!(!masked.text.contains(value), "{value}");
        }
        let data: Value = serde_json::from_str(&masked.text).unwrap();
        assert_eq!(
            data["previous"]["scan_key"],
            data["selected"]["report"]["keys"][0]["fingerprint"]
        );
        assert_eq!(
            data["selected"]["report"]["policy"]["details"]["source"],
            "sshd_t"
        );
        assert!(export(
            dir.path(),
            &t,
            &pair,
            Format::Json,
            true,
            false,
            &masked.revision
        )
        .is_err());
        assert!(!dir.path().join("exports").exists());
        for (f, full) in [(Format::Markdown, true), (Format::Json, false)] {
            let p = preview(&t, &pair, f, full, false).unwrap();
            assert_eq!(p.text.contains("SHA256:"), full);
            let path = export(dir.path(), &t, &pair, f, full, false, &p.revision).unwrap();
            assert!(
                Path::new(&path).starts_with(dir.path().canonicalize().unwrap().join("exports"))
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), p.text);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(std::fs::metadata(path).unwrap().mode() & 0o077, 0);
            }
        }
    }

    #[test]
    fn markdown_translates_labels_without_changing_report_data_or_identifiers() {
        let t = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let mut s = Snapshot::default();
        s.append(extended("ok"), 10, Some(fingerprint_of_blob(b"key-a")));
        let mut end = extended("manual");
        end.file_mode = Some("0644".into());
        s.append(end, 20, None);
        let pair = s.select(20, Some(10)).unwrap();
        for full in [false, true] {
            let json_ru = preview(&t, &pair, Format::Json, full, false).unwrap();
            let json_en = preview(&t, &pair, Format::Json, full, true).unwrap();
            assert_eq!(json_ru.text, json_en.text);
            assert_eq!(json_ru.revision, json_en.revision);
            let ru = preview(&t, &pair, Format::Markdown, full, false).unwrap();
            let en = preview(&t, &pair, Format::Markdown, full, true).unwrap();
            assert_ne!(ru.revision, en.revision);
            assert!(ru.text.starts_with("# Проверка доступа SSH\n\n"));
            assert!(en.text.starts_with("# SSH access audit\n\n"));
            assert!(en.text.contains("| Previous | 10 |"));
            assert!(en.text.contains("| Selected | 20 |"));
            assert!(en.text.contains("## Comparison"));
            assert!(en.text.contains("Main key file · added 0, removed 0."));
            assert!(en.text.contains("Policy comparison · compared"));
            assert!(en.text.contains("file_mode · 0600 → 0644"));
            assert_eq!(
                en.text
                    .contains("Identifiers have been replaced with aliases."),
                !full
            );
            let json_block = json_en
                .text
                .lines()
                .map(|line| format!("    {line}\n"))
                .collect::<String>();
            assert!(en.text.ends_with(&format!("## Audit data\n\n{json_block}")));
            assert!(ru
                .text
                .ends_with(&format!("## Данные проверки\n\n{json_block}")));
        }
    }

    #[test]
    fn export_requires_preview_in_the_requested_language() {
        let t = Target::for_profile(&profile("192.0.2.1")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut s = Snapshot::default();
        s.append(serde_json::from_value(gap_wire()).unwrap(), 10, None);
        let selected = s.select(10, None).unwrap();
        let en = preview(&t, &selected, Format::Markdown, false, true).unwrap();
        assert!(en.text.contains("| no data | no data |"));
        assert!(!en.text.contains("## Comparison"));
        assert!(export(
            dir.path(),
            &t,
            &selected,
            Format::Markdown,
            false,
            false,
            &en.revision
        )
        .is_err());
        assert!(!dir.path().join("exports").exists());
        let path = export(
            dir.path(),
            &t,
            &selected,
            Format::Markdown,
            false,
            true,
            &en.revision,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), en.text);
    }
}
