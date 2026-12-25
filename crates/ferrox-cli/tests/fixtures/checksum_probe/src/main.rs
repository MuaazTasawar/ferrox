//! Exits 7 if the runtime flagged tampering, 0 otherwise. `start()` runs the
//! embedded post-link checksum check synchronously, so the exit code reflects
//! it immediately.
fn main() {
    ferrox_runtime::checksum::start();
    if ferrox_runtime::tamper_detected() {
        std::process::exit(7);
    }
    println!("ok");
}
