#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod live;
#[cfg(any(target_os = "linux", test))]
mod placement;

fn main() {
    #[cfg(target_os = "linux")]
    let result = live::run();
    #[cfg(not(target_os = "linux"))]
    let result: anyhow::Result<()> = Err(anyhow::anyhow!("Requires Recovery Linux"));
    if let Err(error) = result {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
