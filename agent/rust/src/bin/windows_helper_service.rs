//! Opt-in, non-elevating diagnostic SCM service candidate. No installer.
fn main() {
    #[cfg(windows)]
    if commandcore_agent_rust::windows_helper_service::run().is_ok() {
        return;
    }
    eprintln!("Windows helper diagnostic service candidate unavailable");
    std::process::exit(1);
}
