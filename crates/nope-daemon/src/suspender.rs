use std::io;

pub fn freeze_process(pid: u32) -> io::Result<()> {
    send_signal(pid, libc::SIGSTOP)
}

pub fn resume_process(pid: u32) -> io::Result<()> {
    send_signal(pid, libc::SIGCONT)
}

pub fn terminate_process(pid: u32) -> io::Result<()> {
    send_signal(pid, libc::SIGTERM)
}

fn send_signal(pid: u32, signal: libc::c_int) -> io::Result<()> {
    if pid == 0 || pid == std::process::id() {
        return Ok(());
    }
    // SAFETY: `pid` is validated non-zero and distinct from self; `libc::kill` is POSIX standard.
    let rc = unsafe { libc::kill(pid as libc::pid_t, signal) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
