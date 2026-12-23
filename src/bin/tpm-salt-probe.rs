//! The chip salt probe (photon docs/global-vault.md, the chip-held vault salt): what this machine's security chip will hold for a user process, and destroy on request.
//! NV storage first on Linux and Windows (define, write, read, undefine 32 bytes under the storage hierarchy's empty authorization); then on Windows the Platform Crypto Provider (a TPM-backed RSA key made, asked twice, deleted). Nothing of the probe stays in the chip; the real salt's key or index is never touched. Run as the ordinary user.
fn main() {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        println!("== NV storage");
        print!("{}", tohu::device::tpm_nv_probe());
    }
    #[cfg(target_os = "windows")]
    {
        println!("== Platform Crypto Provider");
        print!("{}", tohu::device::pcp_probe());
    }
    #[cfg(target_os = "macos")]
    {
        println!("== APFS salt volumes");
        print!("{}", tohu::device::apfs_salt_probe());
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    println!("no chip path on this platform");
    // A double-click on Windows opens a console that closes with the process: wait for Enter so the answer can be read and copied.
    println!("Press Enter to close.");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}
