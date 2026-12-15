use std::{fmt::{self, Write}, sync::{Mutex, OnceLock, atomic::{AtomicU64, Ordering}}, time::Instant};
const CAP: usize = 65536;
const WIDTH: usize = 256;
struct Record { data: [u8; WIDTH], len: usize, truncated: bool }
impl Record { fn new() -> Self { Self { data: [0; WIDTH], len: 0, truncated: false } } }
impl Write for Record {
 fn write_str(&mut self, s: &str) -> fmt::Result {
  let mut n = s.len().min(WIDTH - self.len);
  while !s.is_char_boundary(n) { n -= 1; }
  self.data[self.len..self.len+n].copy_from_slice(&s.as_bytes()[..n]); self.len += n;
  if n != s.len() { self.truncated = true; }
  Ok(())
 }
}
struct Buffer { records: Vec<Record>, capacity: usize, overflow: u64, truncated: u64 }
impl Buffer {
 fn new(capacity: usize) -> Self { Self { records: Vec::with_capacity(capacity), capacity, overflow: 0, truncated: 0 } }
 fn push(&mut self, r: Record) { if self.records.len() == self.capacity { self.overflow += 1; } else { self.truncated += u64::from(r.truncated); self.records.push(r); } }
}
static BUFFER: OnceLock<Mutex<Buffer>> = OnceLock::new();
static CONTENTION: AtomicU64 = AtomicU64::new(0);
pub fn now_ns() -> u128 { static BASE: OnceLock<Instant> = OnceLock::new(); BASE.get_or_init(Instant::now).elapsed().as_nanos() }
pub fn record(args: fmt::Arguments<'_>) {
 let buffer = BUFFER.get_or_init(|| { start_worker(); Mutex::new(Buffer::new(CAP)) });
 let mut r = Record::new(); let _ = r.write_fmt(args);
 match buffer.try_lock() { Ok(mut b) => b.push(r), Err(_) => { CONTENTION.fetch_add(1, Ordering::Relaxed); } }
}
#[cfg(target_os = "android")]
fn start_worker() { std::thread::spawn(|| {
 use std::{io::Write as _, path::Path, time::Duration};
 let dir = Path::new("/data/user/0/live.ditto.dtp/files");
 loop { std::thread::sleep(Duration::from_millis(50));
  let request = dir.join("credit-trace.request");
  if !request.exists() { continue; }
  let _ = std::fs::remove_file(request);
  let Some(buffer) = BUFFER.get() else { continue; };
  let snapshot = { let mut b = buffer.lock().unwrap(); std::mem::replace(&mut *b, Buffer::new(CAP)) };
  let contention = CONTENTION.swap(0, Ordering::Relaxed);
  let tmp = dir.join("credit-trace.tmp");
  let result = (|| -> std::io::Result<()> {
   let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
   writeln!(f, "{{\"records\":{},\"overflow\":{},\"contention\":{},\"truncated\":{}}}", snapshot.records.len(), snapshot.overflow, contention, snapshot.truncated)?;
   for r in snapshot.records { f.write_all(&r.data[..r.len])?; f.write_all(b"\n")?; }
   f.flush()?; drop(f); std::fs::rename(&tmp, dir.join("credit-trace.ready"))?; Ok(())
  })();
  if result.is_err() { let _ = std::fs::write(dir.join("credit-trace.error"), b"flush failed"); }
 }
 }); }
#[cfg(not(target_os = "android"))]
fn start_worker() {}
#[cfg(test)] mod tests { use super::*;
 #[test] fn capacity_and_truncation_are_counted() { let mut b=Buffer::new(1); let mut r=Record::new(); write!(r,"{}", "x".repeat(WIDTH+1)).unwrap(); b.push(r); b.push(Record::new()); assert_eq!((b.records.len(),b.overflow,b.truncated),(1,1,1)); }
 #[test] fn monotonic_clock_is_nondecreasing() { let a=now_ns(); let b=now_ns(); assert!(b>=a); }
}

pub fn enabled() -> bool {
 static ENABLED: OnceLock<bool> = OnceLock::new();
 *ENABLED.get_or_init(|| std::env::var("DITTO_DIAGNOSTIC_CREDIT_TRACE").as_deref() == Ok("1"))
}
pub fn sampled_tag(bytes: &[u8]) -> Option<u64> {
 if !enabled() || bytes.len() < 8 { return None; }
 let mut tail = [0u8; 8]; tail.copy_from_slice(&bytes[bytes.len()-8..]);
 let tag = u64::from_be_bytes(tail);
 (tag & 31 == 0).then_some(tag)
}
pub fn boundary_tag(stage: &str, tag: Option<u64>) {
 if let Some(tag) = tag { record(format_args!("UDPTRACE stage={stage} tag={tag:016x} ns={}", now_ns())); }
}
pub fn packet_boundary(stage: &str, bytes: &[u8]) { boundary_tag(stage, sampled_tag(bytes)); }

pub fn queue_boundary(bytes: &[u8], inbound_depth: usize, outbound_depth: usize, preferred_outbound: bool, inbound_count: u64, outbound_count: u64, control_count: u64) {
 if let Some(tag) = sampled_tag(bytes) {
  record(format_args!("UDPTRACE stage=udp_rx_dequeue tag={tag:016x} ns={} in_depth={inbound_depth} out_depth={outbound_depth} preferred_outbound={} in_count={inbound_count} out_count={outbound_count} ctl_count={control_count}", now_ns(), u8::from(preferred_outbound)));
 }
}
