//! Keep the last normal frame even while the window is maximized or minimized.
//! All sizes and offsets in the file are logical pixels relative to the work area.

use serde::{Deserialize, Serialize};
use ssh_access_core::{guard::ensure_private_dir, profile::atomic_write};
use std::{fs, path::Path, sync::Mutex};
use tauri::{Manager, Monitor, PhysicalPosition, PhysicalSize, Window, WindowEvent};

const FILE: &str = "window-state.json";
const MIN_SIZE: (f64, f64) = (720., 480.);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Display {
    name: Option<String>,
    // Distinguish two screens with the same model name.
    origin: (i32, i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
enum Mode {
    Normal,
    Maximized,
    Fullscreen,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Placement {
    display: Display,
    offset: (f64, f64),
    size: (f64, f64),
    mode: Mode,
}

struct Screen {
    display: Display,
    scale: f64,
    start: PhysicalPosition<i32>,
    area: PhysicalSize<u32>,
}

impl Screen {
    fn new(monitor: Monitor) -> Option<Self> {
        let scale = monitor.scale_factor();
        let area = monitor.work_area();
        if !scale.is_finite() || scale <= 0.0 || area.size.width == 0 || area.size.height == 0 {
            return None;
        }
        Some(Self {
            display: Display {
                name: monitor.name().cloned(),
                origin: (*monitor.position()).into(),
            },
            scale,
            start: area.position,
            area: area.size,
        })
    }

    fn normal(&self, pos: PhysicalPosition<i32>, size: PhysicalSize<u32>) -> Placement {
        Placement {
            display: self.display.clone(),
            offset: (
                (f64::from(pos.x) - f64::from(self.start.x)) / self.scale,
                (f64::from(pos.y) - f64::from(self.start.y)) / self.scale,
            ),
            size: size.to_logical::<f64>(self.scale).into(),
            mode: Mode::Normal,
        }
    }

    fn fit(
        &self,
        saved: &Placement,
        borders: (f64, f64),
        center: bool,
    ) -> (PhysicalPosition<i32>, PhysicalSize<u32>) {
        let axis = |start: i32, available: u32, border: f64, min: f64, size: f64, offset: f64| {
            let frame = (border * self.scale).round();
            let inner = (size * self.scale)
                .round()
                .min(f64::from(available) - frame)
                .max((min * self.scale).round());
            let room = (f64::from(available) - inner - frame).max(0.0);
            let delta = if center {
                room / 2.0
            } else {
                (offset * self.scale).clamp(0.0, room)
            };
            ((f64::from(start) + delta.round()) as i32, inner as u32)
        };
        let (x, w) = axis(
            self.start.x,
            self.area.width,
            borders.0,
            MIN_SIZE.0,
            saved.size.0,
            saved.offset.0,
        );
        let (y, h) = axis(
            self.start.y,
            self.area.height,
            borders.1,
            MIN_SIZE.1,
            saved.size.1,
            saved.offset.1,
        );
        (PhysicalPosition::new(x, y), PhysicalSize::new(w, h))
    }
}

fn choose<'a>(display: &Display, screens: &'a [Screen]) -> Option<&'a Screen> {
    screens.iter().find(|s| s.display == *display).or_else(|| {
        let name = display.name.as_ref()?;
        let mut matches = screens
            .iter()
            .filter(|s| s.display.name.as_ref() == Some(name));
        let only = matches.next()?;
        matches.next().is_none().then_some(only)
    })
}

fn load(dir: &Path) -> Option<Placement> {
    let path = dir.join(FILE);
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let saved: Placement = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (saved.size.0 > 0.0 && saved.size.1 > 0.0).then_some(saved)
}

fn save(dir: &Path, placement: &Placement) -> ssh_access_core::Result<()> {
    ensure_private_dir(dir)?;
    let json = serde_json::to_string(placement)
        .map_err(|_| ssh_access_core::CoreError::invalid("Некорректное положение окна"))?;
    atomic_write(&dir.join(FILE), &json)
}

fn restore(window: &Window, saved: &Placement) -> Option<Mode> {
    let screens: Vec<_> = window
        .available_monitors()
        .ok()?
        .into_iter()
        .filter_map(Screen::new)
        .collect();
    let target = choose(&saved.display, &screens);
    let primary = window
        .primary_monitor()
        .ok()
        .flatten()
        .and_then(Screen::new);
    let screen = target.or(primary.as_ref()).or_else(|| screens.first())?;
    let scale = window.scale_factor().ok()?;
    let outer = window.outer_size().ok()?;
    let inner = window.inner_size().ok()?;
    let borders = (
        f64::from(outer.width.saturating_sub(inner.width)) / scale,
        f64::from(outer.height.saturating_sub(inner.height)) / scale,
    );
    let (position, size) = screen.fit(saved, borders, target.is_none());
    // macOS converts physical coordinates with the window's *current* scale.
    // Windows uses a single physical desktop and may change DPI on the move.
    #[cfg(target_os = "macos")]
    let position = position.to_logical::<f64>(screen.scale);
    #[cfg(windows)]
    window.set_position(position).ok()?;
    window.set_size(size.to_logical::<f64>(screen.scale)).ok()?;
    window.set_position(position).ok()?;
    Some(saved.mode)
}

struct LastFrame(Mutex<Option<Placement>>);

fn capture(window: &Window) -> Option<()> {
    let state = window.try_state::<LastFrame>()?;
    if window.is_minimized().ok()? {
        return None;
    }
    let screen = Screen::new(window.current_monitor().ok()??)?;
    let mode = if window.is_fullscreen().ok()? {
        Mode::Fullscreen
    } else if window.is_maximized().ok()? {
        Mode::Maximized
    } else {
        Mode::Normal
    };
    if mode == Mode::Normal {
        let size = window.inner_size().ok()?;
        if size.width == 0 || size.height == 0 {
            return None;
        }
        let placement = screen.normal(window.outer_position().ok()?, size);
        *state.0.lock().ok()? = Some(placement);
    } else if let Some(last) = state.0.lock().ok()?.as_mut() {
        last.mode = mode;
        last.display = screen.display;
    }
    Some(())
}

pub fn setup(app: &tauri::AppHandle, dir: &Path) -> tauri::Result<()> {
    let Some(main) = app.get_webview_window("main") else {
        return Ok(());
    };
    let window = main.as_ref().window();
    let saved = load(dir);
    let mode = saved.as_ref().and_then(|p| restore(&window, p));
    app.manage(LastFrame(Mutex::new(saved)));
    window.show()?;
    capture(&window);
    match mode {
        Some(Mode::Maximized) => {
            let _ = window.maximize();
        }
        Some(Mode::Fullscreen) => {
            let _ = window.set_fullscreen(true);
        }
        _ => {}
    }
    Ok(())
}

pub fn track(window: &Window, event: &WindowEvent) {
    if window.label() == "main"
        && matches!(
            event,
            WindowEvent::Moved(_)
                | WindowEvent::Resized(_)
                | WindowEvent::ScaleFactorChanged { .. }
                | WindowEvent::CloseRequested { .. }
        )
    {
        capture(window);
    }
}

// Exit also covers Cmd+Q. At this point the native window may be gone.
pub fn persist(app: &tauri::AppHandle, dir: &Path) {
    let Some(state) = app.try_state::<LastFrame>() else {
        return;
    };
    let Ok(last) = state.0.lock() else { return };
    if let Some(frame) = last.as_ref() {
        if save(dir, frame).is_err() {
            eprintln!("Не удалось сохранить положение окна");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(x: i32, scale: f64) -> Screen {
        Screen {
            display: Display {
                name: Some("monitor".into()),
                origin: (x, 0),
            },
            scale,
            start: PhysicalPosition::new(x, 40),
            area: PhysicalSize::new(1920, 1040),
        }
    }

    fn sample() -> Placement {
        screen(-1920, 1.0).normal(
            PhysicalPosition::new(-1860, 110),
            PhysicalSize::new(980, 620),
        )
    }

    #[test]
    fn exact_roundtrip_at_fractional_dpi_and_negative_coordinates() {
        let s = screen(-1920, 1.25);
        let pos = PhysicalPosition::new(-1849, 111);
        let size = PhysicalSize::new(1223, 761);
        assert_eq!(s.fit(&s.normal(pos, size), (16., 40.), false), (pos, size));
    }

    #[test]
    fn moved_display_keeps_logical_offset_and_size_at_new_dpi() {
        let saved = sample();
        let mut screens = [screen(2560, 1.5)];
        let target = choose(&saved.display, &screens).unwrap();
        // The title bar and bottom border need 60 pixels, leaving 50 for the offset.
        assert_eq!(
            target.fit(&saved, (16., 40.), false),
            (
                PhysicalPosition::new(2650, 90),
                PhysicalSize::new(1470, 930)
            )
        );
        screens[0].area.height = 1440;
        assert_eq!(
            screens[0].fit(&saved, (16., 40.), false),
            (
                PhysicalPosition::new(2650, 145),
                PhysicalSize::new(1470, 930)
            )
        );
    }

    #[test]
    fn identical_displays_use_origin_and_missing_display_recenters() {
        let screens = [screen(0, 1.), screen(-1920, 1.)];
        let saved = sample();
        assert_eq!(choose(&saved.display, &screens).unwrap().start.x, -1920);
        let mut primary = screen(0, 1.);
        primary.display.name = Some("laptop".into());
        assert!(choose(&saved.display, std::slice::from_ref(&primary)).is_none());
        assert_eq!(
            primary.fit(&saved, (0., 30.), true),
            (PhysicalPosition::new(470, 235), PhysicalSize::new(980, 620))
        );
    }

    #[test]
    fn fit_keeps_title_bar_available_under_resolution_and_work_area_changes() {
        let mut saved = sample();
        saved.offset = (1e300, -1e300);
        saved.size = (1., 1e300);
        let mut s = screen(0, 1.);
        assert_eq!(
            s.fit(&saved, (16., 40.), false),
            (
                PhysicalPosition::new(1184, 40),
                PhysicalSize::new(720, 1000)
            )
        );
        s.area = PhysicalSize::new(600, 400);
        assert_eq!(
            s.fit(&saved, (16., 40.), false),
            (s.start, PhysicalSize::new(720, 480))
        );
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let window = &config["app"]["windows"][0];
        assert_eq!(window["minWidth"].as_f64(), Some(MIN_SIZE.0));
        assert_eq!(window["minHeight"].as_f64(), Some(MIN_SIZE.1));
    }

    #[test]
    fn persistence_is_isolated_and_invalid_data_uses_defaults() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let other = dir.join("settings.json");
        fs::write(&other, "unchanged").unwrap();
        assert!(load(dir).is_none());
        let mut saved = sample();
        for mode in [Mode::Normal, Mode::Maximized, Mode::Fullscreen] {
            saved.mode = mode;
            save(dir, &saved).unwrap();
            assert_eq!(load(dir).as_ref(), Some(&saved));
        }
        saved.size.1 = 0.;
        save(dir, &saved).unwrap();
        assert!(load(dir).is_none());
        fs::write(dir.join(FILE), "{").unwrap();
        assert!(load(dir).is_none());
        assert_eq!(fs::read_to_string(other).unwrap(), "unchanged");
    }
}
