//! Одноразовые планы принадлежат Rust, клиент получает только номер и описание.
use ssh_access_core::{CoreError, ErrorCode, Result};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(1);
pub fn id() -> String {
    format!(
        "{}-{}-{}",
        ssh_access_core::keygen::now_ms(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}
pub fn stale() -> CoreError {
    CoreError::new(
        ErrorCode::PlanStale,
        "План устарел или уже применён. Подготовьте его заново.",
    )
}
pub struct Registry<T>(Arc<Mutex<HashMap<String, (Instant, T)>>>);
impl<T> Clone for Registry<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<T> Default for Registry<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}
impl<T> Registry<T> {
    pub fn register(&self, record: T) -> Result<String> {
        let id = id();
        let mut map = self.0.lock().map_err(|_| stale())?;
        map.retain(|_, (created, _)| created.elapsed() < Duration::from_secs(600));
        if map.len() >= 64 {
            if let Some(old) = map.iter().min_by_key(|(_, v)| v.0).map(|(k, _)| k.clone()) {
                map.remove(&old);
            }
        }
        map.insert(id.clone(), (Instant::now(), record));
        Ok(id)
    }
    pub fn take(&self, id: &str) -> Result<T> {
        self.0
            .lock()
            .map_err(|_| stale())?
            .remove(id)
            .filter(|(created, _)| created.elapsed() < Duration::from_secs(600))
            .map(|(_, record)| record)
            .ok_or_else(stale)
    }
}
#[test]
fn one_use() {
    let r = Registry::default();
    let id = r.register("a").unwrap();
    assert_eq!(r.take(&id).unwrap(), "a");
    assert!(r.take(&id).is_err());
}
