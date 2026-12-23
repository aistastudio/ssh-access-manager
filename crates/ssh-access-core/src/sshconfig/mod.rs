//! Статический разбор `~/.ssh/config` без исполнения.
//!
//! ТЗ, C01: импорт не исполняет ничего. Разбираются `Host`, отрицания, `Match`,
//! `Include` с глубиной до 16 и выявлением циклов. Выявляются `Match exec`,
//! `ProxyCommand`, `LocalCommand`, `RemoteCommand`, `KnownHostsCommand`,
//! внешние провайдеры и неизвестные `Include`. Неизвестные директивы не
//! разворачиваются в рабочие значения по догадке.

pub mod effective;
pub mod validate;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Максимальная глубина Include по ТЗ.
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// Вид блока конфигурации.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    Host,
    Match,
}

/// Один параметр блока.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Param {
    pub keyword: String,
    /// Значение параметра; для директив без значения — `None`.
    pub value: Option<String>,
    /// Номер строки в исходном файле.
    pub line: usize,
    /// Путь к файлу-источнику.
    pub source: PathBuf,
}

/// Блок `Host` или `Match`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigEntry {
    pub kind: EntryKind,
    /// Шаблоны `Host` (для `Match` — пусто).
    pub patterns: Vec<String>,
    /// Исходный текст критерия `Match`.
    pub match_criteria: Option<String>,
    pub params: Vec<Param>,
    pub source: PathBuf,
    pub line: usize,
}

/// Тип обнаруженного риска при импорте.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskKind {
    /// `Match` с исполняемым условием.
    MatchExec,
    /// `ProxyCommand` и другие команды, исполняемые клиентом.
    ExecCommand,
    /// `Include`, который не удалось разрешить или он вне разрешённых корней.
    UnknownInclude,
    /// `Match` без возможности вычислить контекст.
    UnresolvedMatch,
}

/// Обнаруженный риск импорта.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRisk {
    pub kind: RiskKind,
    pub detail: String,
    pub source: PathBuf,
    pub line: usize,
}

/// Результат разбора конфигурации.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedConfig {
    pub entries: Vec<ConfigEntry>,
    pub risks: Vec<ConfigRisk>,
    /// Файлы, реально прочитанные при разборе.
    pub sources: Vec<PathBuf>,
}

impl ParsedConfig {
    /// Признак наличия рисков, из-за которых профиль нельзя отдавать OpenSSH.
    pub fn has_blocking_risks(&self) -> bool {
        self.risks.iter().any(|risk| {
            matches!(
                risk.kind,
                RiskKind::MatchExec | RiskKind::ExecCommand | RiskKind::UnknownInclude
            )
        })
    }

    /// Все директивы, которые при разборе признаны исполняемыми.
    pub fn exec_directives(&self) -> Vec<&Param> {
        self.entries
            .iter()
            .flat_map(|entry| entry.params.iter())
            .filter(|param| is_exec_directive(&param.keyword))
            .collect()
    }
}

/// Директивы, которые клиент исполняет при подключении.
pub fn is_exec_directive(keyword: &str) -> bool {
    matches!(
        keyword.to_ascii_lowercase().as_str(),
        "proxycommand"
            | "localcommand"
            | "remotecommand"
            | "knownhostscommand"
            | "proxyusefdpass"
            | "pkcs11provider"
            | "securitykeyprovider"
    )
}

/// Параметры загрузки конфигурации.
#[derive(Debug, Clone)]
pub struct LoadOptions {
    /// Разрешённые корни для `Include`. Файл вне корней не читается.
    pub allowed_roots: Vec<PathBuf>,
    /// Максимальная глубина вложенных `Include`.
    pub max_include_depth: usize,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            allowed_roots: Vec::new(),
            max_include_depth: MAX_INCLUDE_DEPTH,
        }
    }
}

/// Разбирает конфигурацию и подключает `Include` в пределах разрешённых корней.
pub fn load(root: &Path, options: &LoadOptions) -> Result<ParsedConfig> {
    let mut parsed = ParsedConfig {
        entries: Vec::new(),
        risks: Vec::new(),
        sources: Vec::new(),
    };
    let mut stack: Vec<PathBuf> = Vec::new();
    load_recursive(root, options, &mut parsed, &mut stack, 0)?;
    Ok(parsed)
}

fn load_recursive(
    path: &Path,
    options: &LoadOptions,
    parsed: &mut ParsedConfig,
    stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<()> {
    if !options.allowed_roots.is_empty() {
        crate::guard::ensure_within_approved(path, &options.allowed_roots)?;
    }
    if parsed.sources.len() >= 256
        || !std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= 1024 * 1024)
    {
        return Err(CoreError::invalid(
            "ограничение на размер или число файлов конфигурации",
        ));
    }
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

    if stack.contains(&canonical) {
        parsed.risks.push(ConfigRisk {
            kind: RiskKind::UnknownInclude,
            detail: format!("цикл Include: {}", canonical.display()),
            source: path.to_path_buf(),
            line: 0,
        });
        return Ok(());
    }
    if depth > options.max_include_depth {
        parsed.risks.push(ConfigRisk {
            kind: RiskKind::UnknownInclude,
            detail: format!(
                "превышена глубина Include ({} > {})",
                depth, options.max_include_depth
            ),
            source: path.to_path_buf(),
            line: 0,
        });
        return Ok(());
    }

    let content = std::fs::read_to_string(path)
        .map_err(|err| CoreError::io(format!("не удалось прочитать {}: {err}", path.display())))?;
    if crate::keys::looks_like_private_material(&content) {
        return Err(CoreError::invalid(
            "импорт остановлен, обнаружен приватный материал",
        ));
    }
    parsed.sources.push(path.to_path_buf());

    let entries = parse_content(&content, path);
    parsed.risks.extend(collect_risks(&entries));
    stack.push(canonical);

    // Порядок блоков сохраняется как в OpenSSH: содержимое Include подставляется
    // на место директивы, поэтому приоритет «первого полученного значения»
    // вычисляется корректно.
    let base = stack.first().unwrap().clone();
    for mut entry in entries {
        let params = std::mem::take(&mut entry.params);
        for param in params {
            if !param.keyword.eq_ignore_ascii_case("include") {
                entry.params.push(param);
                continue;
            }
            parsed.entries.push(entry.clone());
            entry.params.clear();
            let start = parsed.entries.len();
            for target in split_paths(param.value.as_deref().unwrap_or("")) {
                match resolve_include(&target, &base, options) {
                    Ok(paths) => {
                        for resolved in paths {
                            load_recursive(&resolved, options, parsed, stack, depth + 1)?;
                        }
                    }
                    Err(detail) => parsed.risks.push(ConfigRisk {
                        kind: RiskKind::UnknownInclude,
                        detail,
                        source: path.into(),
                        line: param.line,
                    }),
                }
            }
            // Условный Include не должен превращаться в глобальные настройки.
            if entry.kind == EntryKind::Match || !entry.patterns.is_empty() {
                for child in &mut parsed.entries[start..] {
                    if child.kind == EntryKind::Host && child.patterns.is_empty() {
                        child.patterns = entry.patterns.clone();
                        child.kind = entry.kind;
                        child.match_criteria = entry.match_criteria.clone();
                    } else {
                        child.kind = EntryKind::Match;
                        child.match_criteria = Some("вложенный условный Include".into());
                        parsed.risks.push(ConfigRisk {
                            kind: RiskKind::UnresolvedMatch,
                            detail: "вложенный условный Include требует ручной сверки".into(),
                            source: path.into(),
                            line: param.line,
                        });
                    }
                }
            }
        }
        parsed.entries.push(entry);
    }
    stack.pop();
    Ok(())
}

/// Разбирает содержимое файла конфигурации.
pub fn parse_content(content: &str, source: &Path) -> Vec<ConfigEntry> {
    let mut entries: Vec<ConfigEntry> = Vec::new();
    let mut current: Option<ConfigEntry> = None;
    let mut pending = String::new();
    let mut pending_line = 0usize;

    for (index, raw_line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = if pending.is_empty() {
            raw_line.to_string()
        } else {
            let mut joined = pending.clone();
            pending.clear();
            joined.push_str(raw_line.trim_start());
            joined
        };

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.ends_with('\\') {
            pending = trimmed.trim_end_matches('\\').to_string();
            pending_line = line_number;
            continue;
        }
        let _ = pending_line;

        let mut tokens = tokenize(trimmed);
        if let Some((key, value)) = tokens
            .first()
            .and_then(|v| v.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        {
            tokens[0] = key;
            if !value.is_empty() {
                tokens.insert(1, value);
            }
        } else if tokens.get(1).is_some_and(|v| v == "=") {
            tokens.remove(1);
        }
        if tokens.is_empty() {
            continue;
        }
        let keyword = tokens[0].clone();

        if keyword.eq_ignore_ascii_case("host") {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            let patterns = tokens[1..]
                .iter()
                .flat_map(|token| token.split(','))
                .map(|token| token.trim().to_string())
                .filter(|token| !token.is_empty())
                .collect();
            current = Some(ConfigEntry {
                kind: EntryKind::Host,
                patterns,
                match_criteria: None,
                params: Vec::new(),
                source: source.to_path_buf(),
                line: line_number,
            });
            continue;
        }

        if keyword.eq_ignore_ascii_case("match") {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            current = Some(ConfigEntry {
                kind: EntryKind::Match,
                patterns: Vec::new(),
                match_criteria: Some(tokens[1..].join(" ")),
                params: Vec::new(),
                source: source.to_path_buf(),
                line: line_number,
            });
            continue;
        }

        let value = if keyword.eq_ignore_ascii_case("include") {
            Some(
                tokens[1..]
                    .iter()
                    .map(|s| format!("\"{s}\""))
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        } else if tokens.len() > 1 {
            Some(tokens[1..].join(" "))
        } else {
            None
        };
        let param = Param {
            keyword,
            value,
            line: line_number,
            source: source.to_path_buf(),
        };

        match current.as_mut() {
            Some(entry) => entry.params.push(param),
            None => {
                // Параметр вне блока Host/Match: сохраняем как отдельный блок,
                // чтобы он не потерялся молча.
                current = Some(ConfigEntry {
                    kind: EntryKind::Host,
                    patterns: Vec::new(),
                    match_criteria: None,
                    params: vec![param],
                    source: source.to_path_buf(),
                    line: line_number,
                });
            }
        }
    }

    if let Some(entry) = current.take() {
        entries.push(entry);
    }

    entries
}

/// Собирает риски разбора: исполняемые директивы и неразрешённые `Match`.
pub fn collect_risks(entries: &[ConfigEntry]) -> Vec<ConfigRisk> {
    let mut risks = Vec::new();
    for entry in entries {
        for param in &entry.params {
            if is_exec_directive(&param.keyword) {
                risks.push(ConfigRisk {
                    kind: RiskKind::ExecCommand,
                    detail: format!("директива {} может исполнить код клиента", param.keyword),
                    source: entry.source.clone(),
                    line: param.line,
                });
            }
        }
        if entry.kind == EntryKind::Match {
            let criteria = entry.match_criteria.clone().unwrap_or_default();
            if criteria
                .split_whitespace()
                .any(|word| word.eq_ignore_ascii_case("exec"))
            {
                risks.push(ConfigRisk {
                    kind: RiskKind::MatchExec,
                    detail: format!("исполняемое условие Match: {criteria}"),
                    source: entry.source.clone(),
                    line: entry.line,
                });
            } else {
                risks.push(ConfigRisk {
                    kind: RiskKind::UnresolvedMatch,
                    detail: format!("условие Match не вычисляется: {criteria}"),
                    source: entry.source.clone(),
                    line: entry.line,
                });
            }
        }
    }
    risks
}

/// Делит строку на токены, учитывая кавычки, экранирование и комментарии.
pub fn tokenize(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote = None;
    let mut escaped = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            in_token = true;
            escaped = false;
            continue;
        }
        match ch {
            '\\' if chars
                .peek()
                .is_some_and(|c| c.is_whitespace() || matches!(c, '\\' | '"' | '\'' | '#')) =>
            {
                escaped = true;
                in_token = true;
            }
            '"' | '\'' if quote.is_none() || quote == Some(ch) => {
                quote = if quote.is_some() { None } else { Some(ch) };
                in_token = true;
            }
            '#' if quote.is_none() && !in_token => break,
            c if c.is_whitespace() && quote.is_none() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

/// Делит значение `Include` на пути.
fn split_paths(value: &str) -> Vec<String> {
    tokenize(value)
        .into_iter()
        .flat_map(|token| {
            token
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Разрешает путь `Include` в читаемый файл или набор файлов.
///
/// Файл вне разрешённых корней не читается: разбор идёт без исполнения и без
/// чтения файлов, на которые пользователь не дал согласия.
fn resolve_include(
    target: &str,
    including_file: &Path,
    options: &LoadOptions,
) -> std::result::Result<Vec<PathBuf>, String> {
    let candidates = if target.contains('*') || target.contains('?') {
        let base = resolve_path(target, including_file);
        if !options.allowed_roots.is_empty() {
            crate::guard::ensure_within_approved(&base, &options.allowed_roots)
                .map_err(|e| e.message)?;
        }
        let matches = expand_glob(target, including_file);
        if matches.is_empty() {
            return Err(format!("шаблон Include не раскрыт: {target}"));
        }
        matches
    } else {
        vec![resolve_path(target, including_file)]
    };

    let mut files = Vec::new();
    for candidate in candidates {
        let canonical = candidate
            .canonicalize()
            .map_err(|_| format!("Include недоступен: {target}"))?;
        if !options.allowed_roots.is_empty() {
            crate::guard::ensure_within_approved(&candidate, &options.allowed_roots)
                .map_err(|e| e.message)?;
        }
        if canonical.is_file() {
            files.push(canonical)
        }
    }
    if files.is_empty() {
        return Err(format!("файл Include не найден: {target}"));
    }
    Ok(files)
}

/// Приводит относительный путь Include к абсолютному.
fn resolve_path(target: &str, including_file: &Path) -> PathBuf {
    let raw = Path::new(target);
    if raw.is_absolute() {
        return raw.to_path_buf();
    }
    // `~` и `~/` раскрываются в домашний каталог.
    if let Some(rest) = target.strip_prefix("~/") {
        return crate::guard::home_dir().join(rest);
    }
    if target == "~" {
        return crate::guard::home_dir();
    }
    // Относительные Include разрешаются от каталога включающего файла.
    including_file
        .parent()
        .map(|dir| dir.join(raw))
        .unwrap_or_else(|| raw.to_path_buf())
}

/// Раскрывает шаблон Include с `*` и `?` в пределах каталога включающего файла.
fn expand_glob(target: &str, including_file: &Path) -> Vec<PathBuf> {
    let raw = Path::new(target);
    let pattern = raw.file_name().map(|n| n.to_string_lossy().to_string());
    let Some(pattern) = pattern else {
        return Vec::new();
    };
    let dir = match raw.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            if parent.is_absolute() {
                parent.to_path_buf()
            } else if let Some(rest) = parent.to_str().and_then(|p| p.strip_prefix("~/")) {
                crate::guard::home_dir().join(rest)
            } else {
                including_file
                    .parent()
                    .map(|base| base.join(parent))
                    .unwrap_or_else(|| parent.to_path_buf())
            }
        }
        _ => including_file
            .parent()
            .map(|base| base.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".")),
    };

    let Ok(read_dir) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut result: Vec<PathBuf> = read_dir
        .flatten()
        .map(|item| item.path())
        .filter(|path| {
            path.file_name()
                .map(|name| glob_match(&pattern, &name.to_string_lossy()))
                .unwrap_or(false)
        })
        .collect();
    result.sort();
    result
}

/// Простое сопоставление шаблона с `*` и `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);

    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// План добавления директивы `Include` в главный конфиг.
///
/// Директива ставится вне чужих блоков `Host`/`Match`: иначе включённые блоки
/// оказались бы внутри чужого блока и изменили бы его смысл.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludePlan {
    /// Строка директивы.
    pub line: String,
    /// Номер строки, после которой вставляется директива (0 — в начало).
    pub insert_after_line: usize,
    /// Различие в построчном виде.
    pub diff: String,
    /// Директива уже присутствует.
    pub already_included: bool,
    /// Рекомендуется автономный профиль вместо включения в общий файл.
    pub standalone_recommended: bool,
    /// Пояснения к решению.
    pub reasons: Vec<String>,
    /// Конфликтующие псевдонимы.
    pub conflicts: Vec<String>,
}

/// Строит план включения управляемого файла в главный конфиг.
pub fn plan_include(
    existing: &str,
    managed_path: &Path,
    managed_aliases: &[String],
) -> IncludePlan {
    let name = managed_path.to_string_lossy();
    let line = if name.contains(char::is_whitespace) {
        format!("Include \"{name}\"")
    } else {
        format!("Include {name}")
    };
    let mut reasons = Vec::new();
    let mut conflicts = Vec::new();
    let mut already_included = false;
    let mut standalone = false;

    let ssh_root = managed_path.parent().and_then(Path::parent);
    let covers = |word: &str| {
        let pattern = if let Some(rest) = word.strip_prefix("~/.ssh/") {
            ssh_root.map(|dir| dir.join(rest))
        } else if Path::new(word).is_absolute() {
            Some(PathBuf::from(word))
        } else {
            ssh_root.map(|dir| dir.join(word))
        };
        pattern.is_some_and(|p| {
            p.parent() == managed_path.parent() && glob_match(&p.to_string_lossy(), &name)
        })
    };

    // Позиция вставки: перед первым блоком Host/Match, то есть вне чужих блоков.
    let mut insert_at: Option<usize> = None;
    let mut inside_block = false;

    for (index, raw) in existing.lines().enumerate() {
        let trimmed = raw.trim();
        let tokens = tokenize(trimmed);
        let keyword = tokens
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if keyword == "include" && tokens.iter().skip(1).any(|s| covers(s)) {
            if insert_at.is_none() {
                already_included = true
            } else {
                standalone = true;
                reasons.push("Управляемый файл уже включён в условный блок".into());
            }
        }
        if keyword == "host" || keyword == "match" {
            if insert_at.is_none() {
                insert_at = Some(index);
            }
            inside_block = true;
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if raw.starts_with(' ') || raw.starts_with('\t') {
            if !inside_block {
                // Файл начинается с продолжения чужого блока: безопасной позиции нет.
                standalone = true;
                reasons.push(
                    "файл начинается с продолжения чужого блока: безопасной позиции для Include нет"
                        .to_string(),
                );
            }
            continue;
        }
        inside_block = false;
    }

    let insert_after_line = insert_at.unwrap_or_else(|| existing.lines().count());

    // Псевдонимы, уже определённые в главном конфиге.
    let parsed = parse_content(existing, Path::new("/tmp/main-config"));
    if parsed
        .iter()
        .any(|e| e.params.iter().any(|p| is_exec_directive(&p.keyword)))
        || existing
            .lines()
            .any(|l| l.trim().to_ascii_lowercase().starts_with("match exec"))
        || validate::validate_identity_path(&name).is_err()
    {
        standalone = true;
        reasons.push("Нужна ручная проверка команд или пути Include".to_string());
    }
    for entry in &parsed {
        for pattern in &entry.patterns {
            let name: &str = pattern.trim_start_matches('!');
            if managed_aliases.iter().any(|alias| alias == name) {
                conflicts.push(name.to_string());
            }
        }
    }
    if !conflicts.is_empty() {
        standalone = true;
        reasons.push(
            "в главном конфиге уже есть блоки с такими же псевдонимами: возможен конфликт"
                .to_string(),
        );
    }

    // Файл под управлением другого инструмента.
    for raw in existing.lines() {
        let lowered = raw.to_lowercase();
        if (lowered.contains("managed by") || lowered.contains("управляется"))
            && !lowered.contains("ssh-access")
        {
            standalone = true;
            reasons.push("главный конфиг помечен как управляемый другим инструментом".to_string());
            break;
        }
    }

    if already_included {
        reasons.push("директива Include уже присутствует в главном конфиге".to_string());
    } else if standalone {
        reasons.push(
            "безопасное включение не найдено: используйте автономный профиль с -F".to_string(),
        );
    } else {
        reasons.push("директива вставляется вне чужих блоков Host и Match".to_string());
    }

    let mut after = existing.to_string();
    if !already_included && !standalone {
        let mut lines: Vec<String> = existing.lines().map(|line| line.to_string()).collect();
        let position = insert_after_line.min(lines.len());
        lines.insert(position, line.clone());
        if position > 0 && !lines[position - 1].trim().is_empty() {
            lines.insert(position, String::new());
        }
        after = format!("{}\n", lines.join("\n"));
    }

    IncludePlan {
        line,
        insert_after_line,
        diff: crate::profile::diff_text(existing, &after),
        already_included,
        standalone_recommended: standalone,
        reasons,
        conflicts,
    }
}

/// Сопоставляет шаблон `Host` с псевдонимом с учётом отрицаний.
pub fn host_pattern_matches(patterns: &[String], alias: &str) -> bool {
    let mut positive = false;
    for pattern in patterns {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern.as_str()),
        };
        let matched = pattern == "*"
            || glob_match(&pattern.to_ascii_lowercase(), &alias.to_ascii_lowercase());
        if negated && matched {
            return false;
        }
        if !negated && matched {
            positive = true;
        }
    }
    positive
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_paths_keep_extension_spaces_and_windows_separators() {
        assert_eq!(
            tokenize(r#"IdentityFile 'C:\Users\dev\my keys\work.pem' # test"#),
            ["IdentityFile", r"C:\Users\dev\my keys\work.pem"]
        );
        assert_eq!(
            tokenize(r"IdentityFile ~/.ssh/my\ keys/work.pem"),
            ["IdentityFile", "~/.ssh/my keys/work.pem"]
        );
    }

    const SAMPLE: &str = r#"
# Комментарий конфигурации
Host home-pc
    HostName 192.0.2.10
    User alex
    Port 22
    IdentityFile ~/.ssh/id_ed25519_alex_home_laptop
    IdentitiesOnly yes

Host *.example.net office
    HostName %h.example.net
    ProxyCommand ssh -W %h:%p gateway

Host danger
    Match exec "touch /tmp/pwned"
    RemoteCommand /bin/sh
"#;

    #[test]
    fn разбирает_блоки_и_параметры() {
        let entries = parse_content(SAMPLE, Path::new("/tmp/config"));
        assert!(entries.len() >= 4);

        let home = entries
            .iter()
            .find(|e| e.patterns == vec!["home-pc".to_string()]);
        assert!(home.is_some());
        let home = home.expect("блок home-pc");
        assert_eq!(home.kind, EntryKind::Host);
        assert_eq!(home.params.len(), 5);
        assert_eq!(home.params[0].keyword, "HostName");
        assert_eq!(home.params[0].value.as_deref(), Some("192.0.2.10"));
    }

    #[test]
    fn комментарии_и_пустые_строки_не_мешают() {
        let entries = parse_content("# только комментарий\n\n   \n", Path::new("/tmp/config"));
        assert!(entries.is_empty());
    }

    #[test]
    fn обнаруживает_исполняемые_директивы() {
        let entries = parse_content(SAMPLE, Path::new("/tmp/config"));
        let exec: Vec<&str> = entries
            .iter()
            .flat_map(|e| e.params.iter())
            .filter(|p| is_exec_directive(&p.keyword))
            .map(|p| p.keyword.as_str())
            .collect();
        assert!(exec.contains(&"ProxyCommand"));
        assert!(exec.contains(&"RemoteCommand"));
    }

    #[test]
    fn сопоставляет_шаблоны_хоста() {
        assert!(host_pattern_matches(&["home-pc".to_string()], "home-pc"));
        assert!(!host_pattern_matches(&["home-pc".to_string()], "office"));
        assert!(host_pattern_matches(
            &["*.example.net".to_string()],
            "vps.example.net"
        ));
        assert!(host_pattern_matches(
            &["*.example.net".to_string(), "!vps.example.net".to_string()],
            "office.example.net"
        ));
        assert!(!host_pattern_matches(
            &["*.example.net".to_string(), "!vps.example.net".to_string()],
            "vps.example.net"
        ));
    }

    #[test]
    fn директива_include_планируется_вне_чужих_блоков() {
        let existing =
            "Host work\n    HostName work.example\n\nHost home\n    HostName home.example\n";
        let plan = plan_include(
            existing,
            Path::new("/home/alex/.ssh/config.d/ssh-access.conf"),
            &["vps".to_string()],
        );
        assert!(!plan.already_included);
        assert!(!plan.standalone_recommended);
        assert!(plan
            .diff
            .contains("+Include /home/alex/.ssh/config.d/ssh-access.conf"));
    }

    #[test]
    fn конфликт_псевдонимов_переводит_на_автономный_профиль() {
        let existing = "Host vps\n    HostName vps.example\n";
        let plan = plan_include(
            existing,
            Path::new("/home/alex/.ssh/config.d/ssh-access.conf"),
            &["vps".to_string()],
        );
        assert!(plan.standalone_recommended);
        assert_eq!(plan.conflicts, vec!["vps".to_string()]);
    }

    #[test]
    fn wildcard_include_and_conditional_scope() {
        let path = Path::new("/home/alex/.ssh/config.d/ssh-access.conf");
        assert!(plan_include("Include config.d/*.conf", path, &[]).already_included);
        assert!(!plan_include("Include other/ssh-access.conf", path, &[]).already_included);
        assert!(
            plan_include("Host office\n Include config.d/*.conf", path, &[]).standalone_recommended
        );
    }

    #[test]
    fn уже_добавленная_директива_не_дублируется() {
        let existing = "Include ~/.ssh/config.d/ssh-access.conf\n\nHost vps\n";
        let plan = plan_include(
            existing,
            Path::new("/home/alex/.ssh/config.d/ssh-access.conf"),
            &[],
        );
        assert!(plan.already_included);
        assert!(plan.diff.is_empty());
    }

    #[test]
    fn токенизатор_учитывает_кавычки() {
        let tokens = tokenize("ProxyCommand \"ssh -W %h:%p gateway\"");
        assert_eq!(tokens, vec!["ProxyCommand", "ssh -W %h:%p gateway"]);
    }
}
