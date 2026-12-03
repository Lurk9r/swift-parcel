use super::*;

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
};

use windows_sys::Win32::System::{
    ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
    Threading::GetCurrentProcess,
};

const BENCH_SIZE: u64 = 4 * 1024 * 1024 * 1024 + 16 * 1024 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes and transfers a file over 4 GiB"]
async fn loopback_benchmark() {
    benchmark(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes and transfers a file over 4 GiB via TCP/TLS"]
async fn tcp_loopback_benchmark() {
    benchmark(true).await;
}

async fn benchmark(tcp: bool) {
    let dir = files();
    let source = dir.path().join("benchmark.zip");
    let target = dir.path().join("received.zip");
    let initial_hash = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let mut file = std::fs::File::create(&source).unwrap();
                let mut data = vec![0; 1024 * 1024];
                getrandom::fill(&mut data).unwrap();
                let mut hash = Sha256::new();
                for _ in 0..BENCH_SIZE / data.len() as u64 {
                    file.write_all(&data).unwrap();
                    hash.update(&data);
                }
                file.sync_all().unwrap();
                hash.finalize()
            })
            .join()
            .unwrap()
    });
    let runtime = Handle::current();
    let port = if tcp { tcp_port() } else { 0 };
    let mut sender = if tcp {
        start_tcp_send(&runtime, source, port).unwrap()
    } else {
        start_send(&runtime, source, Mode::Direct)
    };
    let code = code(&mut sender).await;
    let mut receiver = if tcp {
        start_tcp_receive(&runtime, "127.0.0.1", port, &code).unwrap()
    } else {
        start_receive(&runtime, &code, false).unwrap()
    };
    let ready = until(&mut receiver, |s| s.phase == Phase::ChooseDestination).await;
    assert_eq!(
        ready.kind,
        if tcp {
            ConnectionKind::TcpDirect
        } else {
            ConnectionKind::Direct
        }
    );
    assert_eq!(ready.offer.unwrap().size, BENCH_SIZE);
    let started = Instant::now();
    let baseline = working_set();
    assert!(receiver.approve(target.clone()));
    let mut samples = Vec::new();
    let result = timeout(Duration::from_secs(600), async {
        loop {
            samples.push(working_set());
            let state = receiver.updates.borrow().clone();
            if state.phase.terminal() {
                return state;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let elapsed = started.elapsed().as_secs_f64();
    assert_eq!(result.phase, Phase::Finished);
    assert_eq!(result.bytes, BENCH_SIZE);
    assert_eq!(terminal(&mut sender).await.phase, Phase::Finished);
    let mut output = std::fs::File::open(target).unwrap();
    assert_eq!(output.metadata().unwrap().len(), BENCH_SIZE);
    let mut hash = Sha256::new();
    std::io::copy(&mut output, &mut hash).unwrap();
    assert_eq!(hash.finalize(), initial_hash);
    let average = samples.iter().sum::<u64>() as f64 / samples.len() as f64;
    let peak = samples.iter().max().unwrap();
    println!(
        "loopback bytes={BENCH_SIZE} seconds={elapsed:.3} MB/s={:.2} working_set_baseline_B={baseline} working_set_avg_B={average:.0} working_set_sampled_peak_B={peak} samples={} sha256={initial_hash:x}",
        BENCH_SIZE as f64 / elapsed / 1_000_000.,
        samples.len()
    );
}

fn working_set() -> u64 {
    let mut memory = PROCESS_MEMORY_COUNTERS::default();
    let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut memory, size) };
    assert_ne!(ok, 0);
    memory.WorkingSetSize as u64
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_silence_after_remote_process_loss() {
    let dir = files();
    let source = dir.path().join("source.zip");
    std::fs::File::create(&source)
        .unwrap()
        .set_len(512 * 1024 * 1024)
        .unwrap();
    let mut sender = start_send(&Handle::current(), source.clone(), Mode::Direct);
    let code = code(&mut sender).await;
    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transfer::tests::windows::network_loss_peer",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(code.as_bytes())
        .unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let ready = tokio::task::spawn_blocking(move || {
        BufReader::new(stdout)
            .lines()
            .any(|line| line.is_ok_and(|s| s == "ready"))
    });
    assert!(
        timeout(Duration::from_secs(10), ready)
            .await
            .unwrap()
            .unwrap()
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(matches!(
        terminal(&mut sender).await.phase,
        Phase::Failed(_)
    ));
    std::fs::remove_file(source).unwrap();
}

#[tokio::test]
#[ignore = "child process of packet_silence_after_remote_process_loss"]
async fn network_loss_peer() {
    let mut code = String::new();
    std::io::stdin().read_to_string(&mut code).unwrap();
    if code.is_empty() {
        return;
    }
    let ticket = Ticket::decode(&code).unwrap();
    let ep = bind(Mode::Direct, false).await.unwrap();
    let conn = ep
        .connect(ticket.address(|_| false).unwrap(), ALPN)
        .await
        .unwrap();
    let (mut writer, mut reader) = conn.open_bi().await.unwrap();
    writer.write_all(&ticket.token).await.unwrap();
    let _ = read_offer(&mut reader).await.unwrap();
    writer.write_all(&[APPROVE]).await.unwrap();
    let _ = reader.read(&mut [0; 4096]).await.unwrap().unwrap();
    println!("ready");
    std::io::stdout().flush().unwrap();
    std::future::pending::<()>().await;
}
