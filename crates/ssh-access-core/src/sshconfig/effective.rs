//! Вычисление эффективных параметров профиля без запуска OpenSSH.
//!
//! ТЗ, C02: большинство параметров берётся по первому найденному значению,
//! некоторые накапливаются, включая `IdentityFile`. Проверять итоговый список
//! предлагаемых идентичностей нужно даже при установленном `IdentitiesOnly`.
//! Эквивалентность произвольным шаблонам не обещается: наличие блоков `Match`
//! фиксируется отдельным признаком.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::sshconfig::{host_pattern_matches, EntryKind, ParsedConfig};

/// Параметры, для которых берётся первое найденное значение.
pub const FIRST_VALUE_KEYWORDS: &[&str] = &[
    "hostname",
    "port",
    "user",
    "identityagent",
    "identitiesonly",
    "stricthostkeychecking",
    "hashknownhosts",
    "hostkeyalias",
    "forwardagent",
    "forwardx11",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "pubkeyauthentication",
    "preferredauthentications",
    "controlmaster",
    "controlpath",
    "controlpersist",
    "connecttimeout",
    "serveraliveinterval",
    "serveralivecountmax",
    "requesttty",
    "sessiontype",
    "canonicalizehostname",
    "permitlocalcommand",
    "canonicalizemaxdots",
];

/// Параметры, значения которых накапливаются.
pub const ACCUMULATED_KEYWORDS: &[&str] = &[
    "identityfile",
    "certificatefile",
    "localforward",
    "remoteforward",
    "dynamicforward",
    "setenv",
    "sendenv",
    "userknownhostsfile",
    "globalknownhostsfile",
    "include",
    "permitremoteopen",
];

/// Итоговые параметры профиля.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectiveConfig {
    pub alias: String,
    /// Параметры с одним значением.
    pub values: BTreeMap<String, String>,
    /// Параметры со списком значений.
    pub lists: BTreeMap<String, Vec<String>>,
    /// Итоговый список предлагаемых идентичностей.
    pub identity_files: Vec<String>,
    pub certificate_files: Vec<String>,
    /// Признак наличия блоков `Match`: контекст не вычислен.
    pub match_blocks_present: bool,
    /// Критерии `Match`, которые остались невычисленными.
    pub unresolved_match_criteria: Vec<String>,
    /// Псевдонимы, для которых найдено совпадение блоков.
    pub matched_patterns: Vec<String>,
    /// Директивы, которые не разобраны: они не участвуют в расчёте.
    pub unknown_directives: Vec<String>,
}

/// Вычисляет эффективные параметры для псевдонима.
pub fn effective_params(config: &ParsedConfig, alias: &str) -> EffectiveConfig {
    let mut first = std::collections::BTreeSet::new();
    let mut result = EffectiveConfig {
        alias: alias.to_string(),
        ..Default::default()
    };

    for entry in &config.entries {
        match entry.kind {
            EntryKind::Match => {
                result.match_blocks_present = true;
                if let Some(criteria) = &entry.match_criteria {
                    if !result.unresolved_match_criteria.contains(criteria) {
                        result.unresolved_match_criteria.push(criteria.clone());
                    }
                }
                continue;
            }
            EntryKind::Host => {}
        }

        if !entry.patterns.is_empty() && !host_pattern_matches(&entry.patterns, alias) {
            continue;
        }
        result.matched_patterns.push(entry.patterns.join(","));

        for param in &entry.params {
            let value = param.value.clone().unwrap_or_default();
            // Ключевые слова OpenSSH нечувствительны к регистру, но в ответе
            // сохраняются в исходном виде.
            let original = param.keyword.clone();
            let keyword = original.to_ascii_lowercase();
            let keyword = keyword.as_str();

            if ACCUMULATED_KEYWORDS.contains(&keyword) {
                let list = result.lists.entry(original.clone()).or_default();
                if !list.contains(&value) {
                    list.push(value.clone());
                }
                if keyword == "identityfile" && !result.identity_files.contains(&value) {
                    result.identity_files.push(value.clone());
                }
                if keyword == "certificatefile" {
                    result.certificate_files.push(value.clone());
                }
                continue;
            }

            if FIRST_VALUE_KEYWORDS.contains(&keyword) {
                if first.insert(keyword.to_owned()) {
                    result.values.insert(original, value);
                }
            } else if !result.unknown_directives.contains(&original) {
                // Нераспознанная директива не разворачивается по догадке, но
                // пользователь должен видеть, что она не учтена.
                result.unknown_directives.push(original);
            }
        }
    }

    result
}

/// Текстовое представление эффективных параметров в порядке OpenSSH.
pub fn render_effective(effective: &EffectiveConfig) -> String {
    let mut lines = Vec::new();
    for (keyword, value) in &effective.values {
        lines.push(format!("{keyword} {value}"));
    }
    for (keyword, values) in &effective.lists {
        for value in values {
            lines.push(format!("{keyword} {value}"));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sshconfig::{parse_content, ConfigRisk};
    use std::path::Path;

    fn config(content: &str) -> ParsedConfig {
        ParsedConfig {
            entries: parse_content(content, Path::new("/tmp/config")),
            risks: Vec::<ConfigRisk>::new(),
            sources: Vec::new(),
        }
    }

    const SAMPLE: &str = r#"
Host home-pc
    HostName 192.0.2.10
    User alex
    IdentityFile ~/.ssh/id_ed25519_alex_home_laptop
    IdentitiesOnly yes

Host *
    IdentityFile ~/.ssh/id_ed25519_fallback
    HostName fallback.example.net
    User nobody

Host home-pc
    Port 2222
    IdentityFile ~/.ssh/id_ed25519_second
"#;

    #[test]
    fn первое_значение_выигрывает_а_списки_накапливаются() {
        let effective = effective_params(&config(SAMPLE), "home-pc");
        assert_eq!(
            effective.values.get("HostName").map(String::as_str),
            Some("192.0.2.10")
        );
        assert_eq!(
            effective.values.get("User").map(String::as_str),
            Some("alex")
        );
        assert_eq!(
            effective.values.get("Port").map(String::as_str),
            Some("2222")
        );
        // IdentityFile накапливается по всем подходящим блокам, включая
        // блок с шаблоном `*`, — итоговый список нужно проверять всегда.
        assert_eq!(effective.identity_files.len(), 3);
        assert_eq!(
            effective.identity_files[0],
            "~/.ssh/id_ed25519_alex_home_laptop"
        );
        assert_eq!(effective.identity_files[1], "~/.ssh/id_ed25519_fallback");
        assert_eq!(effective.identity_files[2], "~/.ssh/id_ed25519_second");
    }

    #[test]
    fn блок_match_отмечается_как_невычисленный() {
        let effective =
            effective_params(&config("Host a\n    Match exec \"id\"\n    Port 22\n"), "a");
        assert!(effective.match_blocks_present);
        assert!(!effective.unresolved_match_criteria.is_empty());
    }
}
