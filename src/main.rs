use anyhow::{Context, Result};
use dnsblast::{cli::Cli, engine, report};
use std::process::ExitCode;

fn main() -> ExitCode {
    match try_main() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("dnsblast: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn try_main() -> Result<u8> {
    let cli = Cli::load()?;
    let plans = cli.plans()?;
    if cli.dry_run {
        if cli.matrix.is_some() {
            let cases: Vec<_> = plans
                .iter()
                .map(|(name, cfg)| report::NamedCase {
                    name: name.clone(),
                    run: engine::ConfigSnapshot::from(cfg),
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&report::Matrix {
                    schema_version: 1,
                    cases
                })?
            );
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&engine::ConfigSnapshot::from(&plans[0].1))?
            );
        }
        return Ok(0);
    }
    report::validate_output(cli.output, cli.output_file.as_deref())?;
    let mut cases = Vec::new();
    let mut status = 0;
    for (name, config) in plans {
        let mut builder = if config.worker_transports.is_empty() {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.worker_threads(config.workers);
            builder
        } else {
            // Dedicated transport runtimes own all worker threads.
            tokio::runtime::Builder::new_current_thread()
        };
        let runtime = builder
            .enable_all()
            .build()
            .context("failed to initialize async runtime")?;
        let run = runtime.block_on(engine::run(config))?;
        if !run.failures.is_empty() {
            status = 1;
        }
        let interrupted = run.interrupted;
        cases.push(report::NamedCase { name, run });
        if interrupted {
            status = 130;
            break;
        }
    }
    if cli.matrix.is_some() {
        report::emit_matrix(
            &report::Matrix {
                schema_version: 1,
                cases,
            },
            cli.output,
            cli.output_file.as_deref(),
        )?;
    } else {
        report::emit(&cases[0].run, cli.output, cli.output_file.as_deref())?;
    }
    Ok(status)
}
