//! The TPM NV probe (photon docs/global-vault.md, the chip-held vault salt): define, write, read and undefine 32 bytes in the chip's NV storage under the storage hierarchy's empty authorization, and print what the chip answered at each step.
//! Run on a Windows or Linux machine as the ordinary user; the verdict decides whether the vault's salt can live in NV there. Nothing stays in the chip afterwards.
fn main() {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    print!("{}", tohu::device::tpm_nv_probe());
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    println!("no TPM path on this platform");
    // A double-click on Windows opens a console that closes with the process: wait for Enter so the answer can be read and copied.
    println!("Press Enter to close.");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}
