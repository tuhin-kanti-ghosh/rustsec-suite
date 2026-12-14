//! `RustSec` Suite desktop entry point.

mod logging;

use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use eframe::egui;
use rustsec_configuration::{AppPaths, load_or_create};
use rustsec_core::{CoreOps, OpOutcome};
use rustsec_event_system::EventBus;
use rustsec_ui::SuiteApp;

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn main() -> anyhow::Result<()> {
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--headless-check")
    {
        return headless_check();
    }
    run()
}

fn run() -> anyhow::Result<()> {
    let paths = AppPaths::resolve().context("resolve application directories")?;
    let config = load_or_create(&paths).context("load configuration")?;
    let _log_guard = logging::init(&paths, config.logging.level).context("start logging")?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting RustSec Suite"
    );

    let events = EventBus::default();
    let ops = CoreOps::start(paths.clone(), config.clone(), events.clone())
        .context("start the core worker")?;

    let theme = config.ui.theme;
    let icon = eframe::icon_data::from_png_bytes(ICON_PNG).context("decode app icon")?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("RustSec Suite")
            .with_app_id("rustsec-suite")
            .with_icon(icon)
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([960.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "RustSec Suite",
        options,
        Box::new(move |cc| {
            rustsec_ui::apply_theme(&cc.egui_ctx, theme);
            Ok(Box::new(SuiteApp::new(config, paths, ops, &events)))
        }),
    )
    .map_err(|error| anyhow::anyhow!("failed to start the UI: {error}"))
}

fn headless_check() -> anyhow::Result<()> {
    let paths = AppPaths::resolve().context("resolve application directories")?;
    let config = load_or_create(&paths).context("load configuration")?;
    let _log_guard = logging::init(&paths, config.logging.level).context("start logging")?;
    tracing::info!("running headless check");

    let events = EventBus::default();
    let ops = CoreOps::start(paths.clone(), config, events).context("start the core worker")?;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        for outcome in ops.drain() {
            match outcome {
                OpOutcome::Ready { projects } => {
                    println!("configuration: ok ({})", paths.config_file().display());
                    println!("storage: ok ({} registered project(s))", projects.len());
                    println!("ok");
                    return Ok(());
                }
                OpOutcome::Fatal { message } => bail!("core engine failed: {message}"),
                _ => {}
            }
        }
        if Instant::now() >= deadline {
            bail!("core engine did not become ready within 10 seconds");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}
