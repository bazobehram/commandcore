//! Disposable Windows candidate test client. No elevated operation or install.
#[cfg(windows)]
fn run() -> anyhow::Result<()> {
    use commandcore_agent_rust::{
        windows_helper_pipe::current_process_matches_account,
        windows_helper_service::{candidate_probe, candidate_test_directory},
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--root"] {
        println!("{}", candidate_test_directory()?.display());
        return Ok(());
    }
    anyhow::ensure!(
        args.len() == 3 && args[0] == "--probe",
        "invalid test invocation"
    );
    anyhow::ensure!(
        current_process_matches_account(&args[1])?,
        "wrong test token"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(candidate_probe());
    match (args[2].as_str(), result) {
        ("running", Ok(reply))
            if reply["available"] == false && reply["max_permission_profile"] == "STANDARD" =>
        {
            Ok(())
        }
        ("policy-denied", Err(error)) if error.to_string() == "probe_io" => Ok(()),
        ("stopped", Err(error))
            if error.to_string() == "probe_connect"
                && error
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::raw_os_error)
                    == Some(2) =>
        {
            Ok(())
        }
        (mode, result) => anyhow::bail!(
            "unexpected candidate probe result for {mode}: {}",
            match result {
                Ok(_) => "unexpected_response".to_owned(),
                Err(error) => error.to_string(),
            }
        ),
    }
}
fn main() {
    #[cfg(windows)]
    match run() {
        Ok(()) => return,
        Err(error) => eprintln!("{error}"),
    }
    std::process::exit(1);
}
