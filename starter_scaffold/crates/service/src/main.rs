use common::SERVICE_NAME;
use service::scm::{parse_cli_args, run_console_with_ctrl_c, CliMode};

use anyhow::Context;

fn main() -> anyhow::Result<()> {
    match parse_cli_args(std::env::args_os().skip(1))? {
        CliMode::SelfTest => run_self_test(),
        CliMode::Console => run_console(),
        CliMode::Service => run_service(),
    }
}

fn tokio_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start 403d Tokio runtime")
}

fn run_self_test() -> anyhow::Result<()> {
    tokio_runtime()?.block_on(async {
        service::etw_collector::self_test().await?;
        println!(
            "Synthetic self-test passed: 8 lifecycle events (ordered and delayed parent), in-memory baseline, no live monitoring."
        );
        Ok(())
    })
}

fn run_console() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    tracing::info!(service = SERVICE_NAME, "{SERVICE_NAME} console mode");
    tokio_runtime()?.block_on(run_console_with_ctrl_c())
}

fn run_service() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        service::scm::run_scm_dispatcher()
    }
    #[cfg(not(windows))]
    {
        Err(service::scm::non_windows_service_mode_error())
    }
}
