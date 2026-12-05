use super::{
    agent::{Agent, Drain, Services},
    deadman::{Clock, Restarter, Scheduler, Spec},
    gate::{Gate, GuardVersionProbe},
    install::{Downloader, sha256_file},
    state::Store,
};
use anyhow::Result;
use sandbox_protocol::{HostUpdateOffer, UpdateMethod};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

pub type Hook = Option<Box<dyn Fn() + Send + Sync>>;
#[derive(Default)]
pub struct Fetcher {
    pub manifest: Mutex<String>,
    pub archive: Mutex<Vec<u8>>,
    pub urls: Mutex<Vec<String>>,
    pub hook: Mutex<Hook>,
}
impl Downloader for Fetcher {
    fn fetch(&self, url: &str, into: &std::path::Path, cap: u64) -> Result<()> {
        self.urls.lock().unwrap().push(url.into());
        let bytes = if url.ends_with("sha256.sum") {
            self.manifest.lock().unwrap().as_bytes().to_vec()
        } else {
            self.archive.lock().unwrap().clone()
        };
        assert!(bytes.len() as u64 <= cap);
        std::fs::write(into, bytes)?;
        if let Some(h) = self.hook.lock().unwrap().as_ref() {
            h();
        }
        Ok(())
    }
}
#[derive(Default)]
pub struct Timer {
    pub spec: Mutex<Option<Spec>>,
    pub arms: AtomicU64,
    pub disarms: AtomicU64,
    pub fail_arm: AtomicBool,
    pub hook: Mutex<Hook>,
}
impl Scheduler for Timer {
    fn arm(&self, spec: &Spec) -> Result<()> {
        self.arms.fetch_add(1, Ordering::SeqCst);
        if let Some(h) = self.hook.lock().unwrap().as_ref() {
            h();
        }
        anyhow::ensure!(
            !self.fail_arm.load(Ordering::SeqCst),
            "injected arm failure"
        );
        *self.spec.lock().unwrap() = Some(spec.clone());
        Ok(())
    }
    fn disarm(&self) -> Result<()> {
        self.disarms.fetch_add(1, Ordering::SeqCst);
        *self.spec.lock().unwrap() = None;
        Ok(())
    }
}
#[derive(Default)]
pub struct DrainFake {
    pub restarted: AtomicBool,
    pub cancels: AtomicU64,
    pub hook: Mutex<Hook>,
}
impl Drain for DrainFake {
    fn wait(&self) -> Result<()> {
        if let Some(h) = self.hook.lock().unwrap().as_ref() {
            h();
        }
        Ok(())
    }
    fn restart(&self) {
        self.restarted.store(true, Ordering::SeqCst);
    }
    fn release(&self) {}
    fn cancel(&self) {
        self.cancels.fetch_add(1, Ordering::SeqCst);
    }
    fn cancelled(&self) -> bool {
        false
    }
}
pub struct Guard(pub Mutex<Option<u32>>);
impl GuardVersionProbe for Guard {
    fn version(&self) -> Option<u32> {
        *self.0.lock().unwrap()
    }
}
pub struct Time(pub AtomicU64);
impl Clock for Time {
    fn now(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
#[derive(Default)]
pub struct Restart {
    pub calls: AtomicU64,
    pub fail: AtomicBool,
    pub waits: Mutex<Vec<std::time::Duration>>,
}
impl Restarter for Restart {
    fn restart(&self) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(!self.fail.load(Ordering::SeqCst), "fake restart failure");
        Ok(())
    }
    fn wait(&self, delay: std::time::Duration) {
        self.waits.lock().unwrap().push(delay);
    }
}

pub struct Rig {
    pub dir: tempfile::TempDir,
    pub agent: Arc<Agent>,
    pub offer: HostUpdateOffer,
    pub fetch: Arc<Fetcher>,
    pub timer: Arc<Timer>,
    pub drain: Arc<DrainFake>,
    pub guard: Arc<Guard>,
    pub clock: Arc<Time>,
    pub restart: Restart,
}
impl Rig {
    pub fn new() -> Self {
        Self::with_live_name("wssp")
    }
    pub fn with_live_name(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join(name);
        std::fs::write(&live, b"previous executable bytes").unwrap();
        let target = "x86_64-unknown-linux-musl";
        let input = dir.path().join(format!("wssp-{target}"));
        std::fs::create_dir(&input).unwrap();
        std::fs::write(input.join("wssp"), "#!/bin/sh\nprintf 'wssp 2.0.0\\n'\n").unwrap();
        let archive = dir.path().join("artifact.tar.xz");
        assert!(
            std::process::Command::new("tar")
                .args(["-cJf"])
                .arg(&archive)
                .arg("-C")
                .arg(dir.path())
                .arg(format!("wssp-{target}"))
                .status()
                .unwrap()
                .success()
        );
        let offer = HostUpdateOffer {
            update_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            version: "2.0.0".into(),
            sha256: sha256_file(&archive).unwrap(),
            required_guard_version: 1,
            rollback_after_secs: 180,
        };
        let fetch = Arc::new(Fetcher {
            manifest: Mutex::new(format!("{}  wssp-{target}.tar.xz\n", offer.sha256)),
            archive: Mutex::new(std::fs::read(archive).unwrap()),
            ..Default::default()
        });
        let timer = Arc::new(Timer::default());
        let drain = Arc::new(DrainFake::default());
        let guard = Arc::new(Guard(Mutex::new(Some(1))));
        let clock = Arc::new(Time(AtomicU64::new(1000)));
        let agent = Agent::new(
            Gate {
                config: dir.path().join("config.toml"),
                live,
                method: UpdateMethod::SelfReplace,
                under_service: true,
                target: target.into(),
            },
            Store::new(dir.path()).unwrap(),
            Services {
                downloader: fetch.clone(),
                guard: guard.clone(),
                scheduler: timer.clone(),
                clock: clock.clone(),
                drain: drain.clone(),
            },
            Arc::new(AtomicBool::new(false)),
        );
        Self {
            dir,
            agent,
            offer,
            fetch,
            timer,
            drain,
            guard,
            clock,
            restart: Restart::default(),
        }
    }
    pub fn run(&self) {
        self.agent.run_offer(&self.offer).unwrap();
    }
    pub fn wait_worker(&self, worker: std::thread::JoinHandle<()>) {
        let (done, wait_done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(worker.join());
        });
        wait_done
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|e| {
                panic!(
                    "update worker did not finish: {e}; state: {:?}; frames: {:?}",
                    self.agent.store.read(),
                    self.agent.drain_frames()
                )
            })
            .expect("update worker panicked");
    }
    pub fn live(&self) -> Vec<u8> {
        std::fs::read(&self.agent.gate.live).unwrap()
    }
    pub fn off(&self) {
        std::fs::write(&self.agent.gate.config, "remote_updates = \"off\"\n").unwrap();
    }
}
