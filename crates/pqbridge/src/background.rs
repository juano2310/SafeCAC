//! The bridge in the background: `safecac-bridge`, which the installers start
//! each time you sign in to the computer.
//!
//! It is the hosted service's bridge for any card reader, kept running. It
//! waits for the network and the service, takes the bridge's address once it
//! is free (a bridge started in a terminal keeps it until it stops), and the
//! link reconnects by itself. One runs per user. Its settings are in
//! `bridge.json` beside the hosted PKI, read again every two seconds, so
//! `pqbridge logs on` and `pqbridge service` reach a running bridge.
//!
//! | | Settings, PKI | Log |
//! |---|---|---|
//! | Windows | `%LOCALAPPDATA%\SafeCAC` | `%LOCALAPPDATA%\SafeCAC\logs\bridge.log` |
//! | macOS | `~/.safecac` | `~/Library/Logs/SafeCAC/bridge.log` |
//! | Linux | `~/.safecac` | `~/.safecac/logs/bridge.log` |

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::{hosted, Bridge};

/// The hosted service a bridge connects to unless told otherwise.
pub const DEFAULT_SERVICE: &str = "https://try.safecac.com";

/// The background bridge's program, beside `pqbridge`.
const PROGRAM: &str = if cfg!(windows) {
    "safecac-bridge.exe"
} else {
    "safecac-bridge"
};

/// How often the settings are read again.
const SETTINGS_EVERY: Duration = Duration::from_secs(2);
/// The first wait before trying the service again, doubled each time up to
/// [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(60);
/// How often a taken address is tried again.
const ADDRESS_EVERY: Duration = Duration::from_secs(5);

/// Where the background bridge keeps its files, for one user.
#[derive(Clone, Debug)]
pub struct Places {
    /// The settings, the hosted PKI, and the files that tell whether a
    /// background bridge runs.
    pub data: PathBuf,
    /// The log, while it is on.
    pub log: PathBuf,
}

impl Places {
    /// The places for the user running this program.
    pub fn for_this_user() -> Result<Self> {
        #[cfg(windows)]
        {
            let local = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
            let data = PathBuf::from(local).join("SafeCAC");
            Ok(Self {
                log: data.join("logs").join("bridge.log"),
                data,
            })
        }
        #[cfg(not(windows))]
        {
            let home = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
            let data = home.join(".safecac");
            let log = if cfg!(target_os = "macos") {
                home.join("Library/Logs/SafeCAC/bridge.log")
            } else {
                data.join("logs/bridge.log")
            };
            Ok(Self { data, log })
        }
    }

    pub fn settings(&self) -> PathBuf {
        self.data.join("bridge.json")
    }

    /// The hosted service's CA certificates, saved for `pqpki show`.
    pub fn pki(&self) -> PathBuf {
        self.data.join("hosted-pki")
    }

    fn lock(&self) -> PathBuf {
        self.data.join("bridge.lock")
    }

    fn pid(&self) -> PathBuf {
        self.data.join("bridge.pid")
    }
}

/// What `pqbridge logs` and `pqbridge service` set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Write the log file.
    #[serde(default)]
    pub logs: bool,
    /// The hosted service, when not try.safecac.com.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

impl Settings {
    /// The settings in `path`; the defaults when there are none yet.
    pub fn read(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Save to `path` whole: a bridge reading it meanwhile sees the old
    /// settings or the new ones.
    pub fn write(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        let staged = path.with_extension("json.new");
        fs::write(&staged, text).with_context(|| format!("writing {}", staged.display()))?;
        fs::rename(&staged, path).with_context(|| format!("writing {}", path.display()))
    }

    /// The service to connect to: the setting, else `SAFECAC_URL`, else
    /// try.safecac.com.
    pub fn service(&self) -> String {
        self.service
            .clone()
            .or_else(|| std::env::var("SAFECAC_URL").ok().filter(|url| !url.trim().is_empty()))
            .unwrap_or_else(|| DEFAULT_SERVICE.to_owned())
            .trim()
            .trim_end_matches('/')
            .to_owned()
    }
}

/// The lock that makes this process the user's one background bridge, held
/// for as long as it runs. The operating system lets go of it when the
/// process ends, however it ends.
struct Instance {
    _lock: File,
}

impl Instance {
    /// Take the lock, or None when another background bridge holds it. A
    /// `pqbridge start` checking for a bridge holds it for an instant, so a
    /// lock that is taken is tried a few more times.
    async fn take(places: &Places) -> Result<Option<Self>> {
        fs::create_dir_all(&places.data).with_context(|| format!("creating {}", places.data.display()))?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(places.lock())
            .with_context(|| format!("opening {}", places.lock().display()))?;
        for _ in 0..5 {
            match lock.try_lock() {
                Ok(()) => {
                    // Read by `pqbridge stop`. The lock file itself cannot be
                    // read on Windows while it is locked.
                    let _ = fs::write(places.pid(), std::process::id().to_string());
                    return Ok(Some(Self { _lock: lock }));
                }
                Err(TryLockError::WouldBlock) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(TryLockError::Error(e)) => {
                    return Err(e).with_context(|| format!("locking {}", places.lock().display()))
                }
            }
        }
        Ok(None)
    }
}

/// Whether a background bridge runs for this user.
pub fn running(places: &Places) -> Result<bool> {
    let lock = match File::open(places.lock()) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("opening {}", places.lock().display())),
    };
    match lock.try_lock() {
        // Nobody held it; it is let go of as `lock` closes.
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e).with_context(|| format!("locking {}", places.lock().display())),
    }
}

/// What the bridge is doing, for the first line of a log turned on while it
/// runs.
static STATE: Mutex<String> = Mutex::new(String::new());

fn set_state(now: String) {
    *STATE.lock().unwrap_or_else(PoisonError::into_inner) = now;
}

fn state() -> String {
    STATE.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Run the background bridge until the process is stopped. Returns at once
/// when another one runs for this user.
pub async fn run() -> Result<()> {
    let places = Places::for_this_user()?;
    let Some(_instance) = Instance::take(&places).await? else {
        let _ = writeln!(
            io::stderr(),
            "safecac-bridge: the SafeCAC bridge is already running. pqbridge logs tells where its log is."
        );
        return Ok(());
    };
    // With no terminal, the log file is the only place for its lines.
    crate::quiet_terminal(!io::stderr().is_terminal());
    std::panic::set_hook(Box::new(|panic| log!("safecac-bridge: {panic}")));
    set_state("starting".to_owned());
    let settings = Settings::read(&places.settings()).unwrap_or_else(|e| {
        log!("safecac-bridge: {e:#}; using the default settings");
        Settings::default()
    });
    if settings.logs {
        switch_log(&places, true);
    }
    let (sender, receiver) = watch::channel(settings);
    tokio::spawn(watch_settings(places.clone(), sender));
    tokio::select! {
        () = keep_serving(&places, receiver) => {}
        () = stopped() => log!("safecac-bridge: stopping"),
    }
    Ok(())
}

/// Serve the service in the settings, starting again when it fails or the
/// setting changes. Never returns.
async fn keep_serving(places: &Places, mut settings: watch::Receiver<Settings>) {
    let mut wait = FIRST_WAIT;
    loop {
        let service = settings.borrow_and_update().service();
        let started = Instant::now();
        tokio::select! {
            ended = serve(places, &service) => {
                if started.elapsed() > LONGEST_WAIT {
                    wait = FIRST_WAIT;
                }
                let e = ended.err().unwrap_or_else(|| anyhow!("the bridge stopped"));
                log!("safecac-bridge: {e:#}; trying again in {}s", wait.as_secs());
                set_state(format!("waiting to try {service} again"));
                tokio::select! {
                    () = tokio::time::sleep(wait) => wait = (wait * 2).min(LONGEST_WAIT),
                    () = changed_service(&mut settings, &service) => wait = FIRST_WAIT,
                }
            }
            () = changed_service(&mut settings, &service) => {
                log!("safecac-bridge: switching to {}", settings.borrow().service());
                wait = FIRST_WAIT;
            }
        }
    }
}

/// One service: its PKI, the bridge's address, then the bridge until it
/// fails. Dropped when the service changes, which ends the link too.
async fn serve(places: &Places, service: &str) -> Result<()> {
    set_state(format!("connecting to {service}"));
    let (config, info) = hosted::prepare_reader(service, "auto", &places.pki()).await?;
    let listen: SocketAddr = info
        .bridge_listen
        .parse()
        .with_context(|| format!("the service's bridge address {:?}", info.bridge_listen))?;
    let bridge = Bridge::new(config, listen)?;
    set_state(format!("waiting for http://{listen}, for {service}"));
    let listener = take_address(listen).await?;
    let _link = (!info.link.is_empty()).then(|| Linked::new(&bridge, info.link.clone(), format!("{}/link", info.demo)));
    set_state(format!("serving http://{listen} for {service}"));
    bridge.clone().serve(listener).await
}

/// A bridge's link to its service, ended when this is dropped.
struct Linked(Arc<Bridge>);

impl Linked {
    fn new(bridge: &Arc<Bridge>, url: String, page: String) -> Self {
        bridge.link_to(url, page);
        Self(bridge.clone())
    }
}

impl Drop for Linked {
    fn drop(&mut self) {
        self.0.unlink();
    }
}

/// The bridge's address, once it is free. A bridge started in a terminal,
/// or another program, may hold it for a while.
async fn take_address(listen: SocketAddr) -> Result<TcpListener> {
    let mut waited = false;
    loop {
        match TcpListener::bind(listen).await {
            Ok(listener) => {
                if waited {
                    log!("safecac-bridge: http://{listen} is free again");
                }
                return Ok(listener);
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                if !waited {
                    if crate::running_at(listen).await {
                        log!("safecac-bridge: another SafeCAC bridge has http://{listen}; this one takes over when it stops");
                    } else {
                        log!("safecac-bridge: another program is using {listen}; waiting for it to let go");
                    }
                    waited = true;
                }
                tokio::time::sleep(ADDRESS_EVERY).await;
            }
            Err(e) => return Err(e).with_context(|| format!("listening on {listen}")),
        }
    }
}

/// Returns when the service in the settings is no longer `service`.
async fn changed_service(settings: &mut watch::Receiver<Settings>, service: &str) {
    loop {
        if settings.changed().await.is_err() {
            // No one changes the settings any more.
            return std::future::pending().await;
        }
        if settings.borrow_and_update().service() != service {
            return;
        }
    }
}

/// Read the settings every [`SETTINGS_EVERY`]; switch the log at once.
async fn watch_settings(places: Places, sender: watch::Sender<Settings>) {
    let path = places.settings();
    let mut complaint: Option<String> = None;
    loop {
        tokio::time::sleep(SETTINGS_EVERY).await;
        match Settings::read(&path) {
            Ok(new) => {
                complaint = None;
                let logs_before = sender.borrow().logs;
                if new.logs != logs_before {
                    switch_log(&places, new.logs);
                }
                sender.send_if_modified(|settings| {
                    let changed = *settings != new;
                    *settings = new;
                    changed
                });
            }
            Err(e) => {
                let text = format!("{e:#}");
                if complaint.as_ref() != Some(&text) {
                    log!("safecac-bridge: {text}; keeping the settings it had");
                    complaint = Some(text);
                }
            }
        }
    }
}

fn switch_log(places: &Places, on: bool) {
    if on {
        match crate::log_file(Some(&places.log)) {
            Ok(()) => log!("safecac-bridge {}: log on; {}", crate::VERSION, state()),
            Err(e) => log!("safecac-bridge: cannot write {}: {e}", places.log.display()),
        }
    } else {
        log!("safecac-bridge: log off");
        let _ = crate::log_file(None);
    }
}

/// Returns when the process is asked to stop. A terminal closing does not
/// stop it.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut terminate), Ok(mut interrupt), Ok(mut hangup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        ) else {
            return std::future::pending().await;
        };
        loop {
            tokio::select! {
                _ = terminate.recv() => return,
                _ = interrupt.recv() => return,
                _ = hangup.recv() => {}
            }
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// `pqbridge start`: start the background bridge unless it runs.
pub fn start() -> Result<()> {
    let places = Places::for_this_user()?;
    if running(&places)? {
        println!("The SafeCAC bridge is running.");
        return Ok(());
    }
    let program = std::env::current_exe()
        .context("finding this program")?
        .with_file_name(PROGRAM);
    launch(&program)?;
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(100));
        if running(&places)? {
            println!("Started the SafeCAC bridge. It also starts each time you sign in to this computer.");
            return Ok(());
        }
    }
    if cfg!(windows) {
        bail!("the SafeCAC bridge did not start. Turn its log on (pqbridge logs on), start it again and read the log")
    }
    bail!(
        "the SafeCAC bridge did not start. Run {} here to see why",
        program.display()
    )
}

/// Start `program` on its own: it outlives this one and any terminal.
// It is not waited for: it runs until it is stopped, long after this exits.
#[allow(clippy::zombie_processes)]
fn launch(program: &Path) -> Result<()> {
    let mut command = Command::new(program);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    command
        .spawn()
        .with_context(|| format!("starting {}", program.display()))?;
    Ok(())
}

/// `pqbridge stop`: stop the background bridge until it is started again or
/// the user next signs in.
pub fn stop() -> Result<()> {
    let places = Places::for_this_user()?;
    if !running(&places)? {
        println!("The SafeCAC bridge is not running.");
        return Ok(());
    }
    let pid: u32 = fs::read_to_string(places.pid())
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .context("the SafeCAC bridge is running, but its process ID is not known")?;
    end(pid)?;
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(100));
        if !running(&places)? {
            println!(
                "Stopped the SafeCAC bridge. It starts again each time you sign in to this computer, or with pqbridge start."
            );
            return Ok(());
        }
    }
    bail!("the SafeCAC bridge (process {pid}) did not stop")
}

/// End process `pid`: politely where the system can (the bridge then exits
/// as stopped, so it is not restarted), at once on Windows.
fn end(pid: u32) -> Result<()> {
    let mut command = if cfg!(windows) {
        let mut taskkill = Command::new("taskkill");
        taskkill.args(["/F", "/PID", &pid.to_string()]);
        taskkill
    } else {
        let mut kill = Command::new("kill");
        kill.arg(pid.to_string());
        kill
    };
    let status = command.stdout(Stdio::null()).status().context("stopping the bridge")?;
    ensure!(status.success(), "could not stop process {pid}");
    Ok(())
}

/// What `pqbridge logs` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum LogSwitch {
    /// Write the log from now on.
    On,
    /// Stop writing it.
    Off,
    /// Turn it on and show new lines as they come, until Ctrl+C.
    Follow,
}

/// `pqbridge logs`: turn the background bridge's log on or off, follow it,
/// or say whether it is on and where it is.
pub fn logs(switch: Option<LogSwitch>) -> Result<()> {
    let places = Places::for_this_user()?;
    let path = places.settings();
    let mut settings = Settings::read(&path)?;
    let log = places.log.display();
    match switch {
        None if settings.logs => {
            println!("The log is on: {log}");
            println!("Follow it with pqbridge logs follow; turn it off with pqbridge logs off.");
        }
        None => println!("The log is off. pqbridge logs on turns it on; it goes to {log}"),
        Some(LogSwitch::On) => {
            settings.logs = true;
            settings.write(&path)?;
            println!("The log is on: {log}");
            println!("Follow it with pqbridge logs follow.");
        }
        Some(LogSwitch::Off) => {
            settings.logs = false;
            settings.write(&path)?;
            println!("The log is off.");
        }
        Some(LogSwitch::Follow) => {
            if !settings.logs {
                settings.logs = true;
                settings.write(&path)?;
            }
            say_if_stopped(&places)?;
            println!("Following {log}. Ctrl+C stops following; the log stays on until pqbridge logs off.");
            return follow(&places.log);
        }
    }
    say_if_stopped(&places)
}

/// `pqbridge service`: the hosted service the background bridge connects
/// to, a new one, or `default` for try.safecac.com.
pub fn service(url: Option<&str>) -> Result<()> {
    let places = Places::for_this_user()?;
    let path = places.settings();
    let mut settings = Settings::read(&path)?;
    match url.map(str::trim) {
        None => println!("The SafeCAC bridge connects to {}.", settings.service()),
        Some("default") => {
            settings.service = None;
            settings.write(&path)?;
            println!("The SafeCAC bridge connects to {}.", settings.service());
        }
        Some(url) => {
            ensure!(
                url.starts_with("https://") || url.starts_with("http://"),
                "a service is an http:// or https:// address, such as {DEFAULT_SERVICE}"
            );
            settings.service = Some(url.trim_end_matches('/').to_owned());
            settings.write(&path)?;
            println!(
                "The SafeCAC bridge connects to {} from now on; a running bridge switches within seconds.",
                settings.service()
            );
        }
    }
    say_if_stopped(&places)
}

fn say_if_stopped(places: &Places) -> Result<()> {
    if !running(places)? {
        println!("The SafeCAC bridge is not running; pqbridge start starts it.");
    }
    Ok(())
}

/// Show the log's last lines, then each new one, until the process is
/// stopped. A log that starts again is followed from its start.
fn follow(path: &Path) -> Result<()> {
    let mut out = io::stdout().lock();
    let mut at = last_lines(path, 20, &mut out)?;
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let Ok(length) = fs::metadata(path).map(|m| m.len()) else {
            continue;
        };
        if length < at {
            at = 0;
        }
        if length > at {
            let mut file = File::open(path)?;
            file.seek(SeekFrom::Start(at))?;
            let mut new = Vec::new();
            file.take(length - at).read_to_end(&mut new)?;
            at += new.len() as u64;
            out.write_all(&new)?;
            out.flush()?;
        }
    }
}

/// Write the last `count` lines of the log, and say where they end.
fn last_lines(path: &Path, count: usize, out: &mut impl Write) -> Result<u64> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let length = file.metadata()?.len();
    let from = length.saturating_sub(64 * 1024);
    file.seek(SeekFrom::Start(from))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    let text = String::from_utf8_lossy(&tail);
    let lines: Vec<&str> = text.lines().collect();
    for line in &lines[lines.len().saturating_sub(count)..] {
        writeln!(out, "{line}")?;
    }
    out.flush()?;
    Ok(from + tail.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(name: &str) -> Places {
        let data = std::env::temp_dir().join(format!("pqbridge-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        Places {
            log: data.join("logs").join("bridge.log"),
            data,
        }
    }

    #[test]
    fn settings_are_saved_and_read_back() {
        let places = places("settings");
        let path = places.settings();
        assert_eq!(Settings::read(&path).unwrap(), Settings::default());
        let settings = Settings {
            logs: true,
            service: Some("http://127.0.0.1:8080".into()),
        };
        settings.write(&path).unwrap();
        assert_eq!(Settings::read(&path).unwrap(), settings);
        assert_eq!(settings.service(), "http://127.0.0.1:8080");
        // Names it does not know, from a newer version, are left alone.
        fs::write(&path, r#"{"logs": false, "later": 1}"#).unwrap();
        assert_eq!(Settings::read(&path).unwrap(), Settings::default());
        fs::write(&path, "{").unwrap();
        assert!(Settings::read(&path).is_err());
        fs::remove_dir_all(&places.data).unwrap();
    }

    #[tokio::test]
    async fn one_background_bridge_runs_per_user() {
        let places = places("instance");
        assert!(!running(&places).unwrap());
        let first = Instance::take(&places).await.unwrap().expect("the first one runs");
        assert!(running(&places).unwrap());
        assert!(Instance::take(&places).await.unwrap().is_none());
        assert_eq!(
            fs::read_to_string(places.pid()).unwrap(),
            std::process::id().to_string()
        );
        drop(first);
        assert!(!running(&places).unwrap());
        assert!(Instance::take(&places).await.unwrap().is_some());
        fs::remove_dir_all(&places.data).unwrap();
    }

    #[test]
    fn the_log_shows_its_last_lines() {
        let places = places("tail");
        fs::create_dir_all(places.log.parent().unwrap()).unwrap();
        let mut out = Vec::new();
        assert_eq!(last_lines(&places.log, 2, &mut out).unwrap(), 0);
        fs::write(&places.log, "one\ntwo\nthree\n").unwrap();
        assert_eq!(last_lines(&places.log, 2, &mut out).unwrap(), 14);
        assert_eq!(String::from_utf8(out).unwrap(), "two\nthree\n");
        fs::remove_dir_all(&places.data).unwrap();
    }
}
