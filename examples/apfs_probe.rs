//! A probe, run by hand on a Mac: can a process with no elevated rights make a small APFS volume, keep a secret on it across an unmount, and delete the volume?
//!
//! Why it is asked (owner, 2026-12-22): a Mac has no chip slot an app can write and later destroy.
//! On a Mac with a T2 or Apple silicon every APFS volume has its own key kept by the Secure Enclave, and deleting the volume is said to destroy that key.
//! If an ordinary user can make and delete such a volume, a vault salt kept on one is destroyed in the chip by deleting it.
//!
//! What it does, each step printed with the command's own output and exit status:
//! - reads which device `/` is on (statfs, no command output is read for it);
//! - adds a volume named `tohu-salt-probe` to that container, mounted at a fresh directory under the temporary directory;
//! - writes 32 random bytes there, reads them back, unmounts, mounts again, reads them back again;
//! - prints what `diskutil info` says of the volume (whether it is encrypted, and by what);
//! - deletes the volume, and checks nothing is mounted there any more.
//!
//! It deletes only a volume it made: one mounted at its own fresh directory, on a device other than the one `/` is on.
//! Nothing of this is used by tohu; it is here so the answer is found before anything is built on it.
//! Whoever runs it notes what the screen did: a password or Touch ID prompt at any step is part of the answer, and the probe cannot see one.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("apfs_probe runs on macOS only");
}

#[cfg(target_os = "macos")]
fn main() {
    mac::run();
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::{CStr, CString};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const NAME: &str = "tohu-salt-probe";

    /// Run one command and print everything it said. True when it exited with success.
    fn step(what: &str, program: &str, args: &[&str]) -> bool {
        println!("\n== {what}");
        println!("   $ {program} {}", args.join(" "));
        let started = std::time::Instant::now();
        match Command::new(program).args(args).output() {
            Ok(out) => {
                for (name, bytes) in [("out", &out.stdout), ("err", &out.stderr)] {
                    for line in String::from_utf8_lossy(bytes).lines() {
                        println!("   {name}| {line}");
                    }
                }
                println!("   exit {:?} after {:?}", out.status.code(), started.elapsed());
                out.status.success()
            }
            Err(e) => {
                println!("   did not start: {e}");
                false
            }
        }
    }

    /// Where `path` is mounted from and at, as the kernel says: (device, mount point, filesystem name).
    fn mounted(path: &Path) -> Option<(String, PathBuf, String)> {
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a NUL-terminated path and `s` is a statfs the call fills.
        if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 {
            return None;
        }
        // SAFETY: the kernel NUL-terminates each of the three names inside its fixed array.
        let text = |p: *const libc::c_char| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        Some((text(s.f_mntfromname.as_ptr()), PathBuf::from(text(s.f_mntonname.as_ptr())), text(s.f_fstypename.as_ptr())))
    }

    fn secret() -> Option<[u8; 32]> {
        let mut b = [0u8; 32];
        std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut b).ok()?;
        Some(b)
    }

    pub fn run() {
        // SAFETY: geteuid takes nothing and cannot fail.
        let euid = unsafe { libc::geteuid() };
        println!("apfs_probe: effective user id {euid}{}", if euid == 0 { " (ROOT: run it as an ordinary user, or the answer means nothing)" } else { "" });
        step("the system", "sw_vers", &[]);
        step("the processor", "sysctl", &["-n", "machdep.cpu.brand_string"]);

        let Some((root_dev, _, root_fs)) = mounted(Path::new("/")) else {
            return println!("\nRESULT: statfs of / failed; nothing was made");
        };
        println!("\n/ is {root_fs} on {root_dev}");

        let dir = std::env::temp_dir().join(format!("{NAME}-{}", std::process::id()));
        if let Err(e) = std::fs::create_dir(&dir) {
            return println!("\nRESULT: the mount directory {} was not made ({e}); nothing was made", dir.display());
        }
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        let Some((before_dev, ..)) = mounted(&dir) else {
            return println!("\nRESULT: statfs of the mount directory failed; nothing was made");
        };
        let at = dir.to_string_lossy().into_owned();

        // A quota keeps the volume from ever growing into the container; a diskutil that refuses the option is asked again without it.
        let added = step("add a volume with a quota", "diskutil", &["apfs", "addVolume", &root_dev, "APFS", NAME, "-quota", "64m", "-mountpoint", &at])
            || step("add a volume with no quota", "diskutil", &["apfs", "addVolume", &root_dev, "APFS", NAME, "-mountpoint", &at]);

        // Ours only when something new is mounted exactly at our fresh directory, from a device that is neither /'s nor the one the directory was on before.
        let ours = mounted(&dir).filter(|(dev, on, _)| *on == dir && *dev != root_dev && *dev != before_dev);
        let Some((dev, _, fs)) = ours else {
            let _ = std::fs::remove_dir(&dir);
            return println!("\nRESULT: no volume of ours is mounted at {at} (addVolume {}); nothing to delete", if added { "said it succeeded" } else { "failed" });
        };
        println!("\nour volume is {fs} on {dev}, mounted at {at}");
        step("what the system says of it", "diskutil", &["info", &dev]);

        let file = dir.join("salt");
        let wrote = secret().filter(|s| std::fs::write(&file, s).is_ok());
        let read_first = wrote.is_some() && std::fs::read(&file).ok().as_deref() == wrote.as_ref().map(|s| s.as_slice());
        println!("\nwrote 32 random bytes and read them back: {read_first}");

        let unmounted = step("unmount it", "diskutil", &["unmount", &dev]);
        let gone_while_unmounted = mounted(&dir).is_some_and(|(d, ..)| d != dev);
        let remounted = step("mount it again", "diskutil", &["mount", "-mountPoint", &at, &dev]);
        let read_again = wrote.is_some() && std::fs::read(&file).ok().as_deref() == wrote.as_ref().map(|s| s.as_slice());
        println!("\nunmounted: {unmounted}; nothing of it at the directory while unmounted: {gone_while_unmounted}; mounted again: {remounted}; the same bytes read after the remount: {read_again}");

        let deleted = step("delete the volume", "diskutil", &["apfs", "deleteVolume", &dev]);
        let gone = mounted(&dir).is_none_or(|(d, ..)| d != dev);
        let _ = std::fs::remove_dir(&dir);
        step("the container afterwards", "diskutil", &["apfs", "list"]);

        println!("\nRESULT");
        println!("  ran as an ordinary user:            {}", euid != 0);
        println!("  volume added:                       true ({dev})");
        println!("  secret written and read:            {read_first}");
        println!("  secret survived unmount and mount:  {}", unmounted && remounted && read_again);
        println!("  volume deleted:                     {}", deleted && gone);
        if !(deleted && gone) {
            println!("  THE VOLUME MAY STILL EXIST: remove it by hand with `diskutil apfs deleteVolume {dev}`");
        }
        println!("  Say whether a password or Touch ID prompt appeared, and at which step.");
    }
}
