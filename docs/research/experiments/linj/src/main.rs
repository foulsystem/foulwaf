// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Differential test: C libinjection v4.0.3 (vendored, via cc) vs barbacane-libinjection 0.1.4 (pure Rust).
use std::ffi::c_char;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn libinjection_sqli(s: *const c_char, slen: usize, fingerprint: *mut c_char) -> i32;
    fn libinjection_xss(s: *const c_char, slen: usize) -> i32;
}

fn c_sqli(b: &[u8]) -> (bool, String) {
    let mut fp = [0 as c_char; 8];
    let r = unsafe { libinjection_sqli(b.as_ptr().cast(), b.len(), fp.as_mut_ptr()) };
    let fp: Vec<u8> = fp.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    (r == 1, String::from_utf8_lossy(&fp).into_owned())
}
fn c_xss(b: &[u8]) -> bool {
    unsafe { libinjection_xss(b.as_ptr().cast(), b.len()) == 1 }
}
fn r_sqli(b: &[u8]) -> (bool, String) {
    let r = libinjectionrs::detect_sqli(b);
    let fp = r.fingerprint.as_ref().map(|f| f.to_string()).unwrap_or_default();
    (r.is_injection(), fp)
}
fn r_xss(b: &[u8]) -> bool {
    libinjectionrs::detect_xss(b).is_injection()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn main() {
    if std::env::var("BENCH").is_ok() { bench(); return; }
    let corpus: Vec<Vec<u8>> = std::fs::read_to_string("corpus.hex").unwrap().lines().map(hex).collect();
    let mutations: usize = std::env::var("MUT").ok().and_then(|v| v.parse().ok()).unwrap_or(1_000_000);
    let mut inputs = corpus.clone();
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let alphabet = b"'\"`;()-#/*=<>&|!%_ \t\n\r0123456789abcdefORANDSELECTUNIONscript:onerror\\\x00\xff";
    for _ in 0..mutations {
        let mut v = corpus[(rng.next() as usize) % corpus.len()].clone();
        for _ in 0..(1 + rng.next() % 4) {
            let op = rng.next() % 3;
            let pos = if v.is_empty() { 0 } else { (rng.next() as usize) % v.len() };
            let ch = alphabet[(rng.next() as usize) % alphabet.len()];
            match op {
                0 => v.insert(pos, ch),
                1 if !v.is_empty() => { v.remove(pos); }
                _ if !v.is_empty() => v[pos] = ch,
                _ => v.push(ch),
            }
        }
        inputs.push(v);
    }

    let (mut sqli_pos, mut xss_pos) = (0usize, 0usize);
    let (mut d_sqli, mut d_fp, mut d_xss) = (0usize, 0usize, 0usize);
    let mut shown = 0;
    let (mut tc, mut tr) = (Duration::ZERO, Duration::ZERO);
    for b in &inputs {
        let t = Instant::now();
        let (cs, cfp) = c_sqli(b);
        let cx = c_xss(b);
        tc += t.elapsed();
        let t = Instant::now();
        let (rs, rfp) = r_sqli(b);
        let rx = r_xss(b);
        tr += t.elapsed();
        sqli_pos += cs as usize;
        xss_pos += cx as usize;
        let mut bad = false;
        if cs != rs { d_sqli += 1; bad = true; }
        else if cs && cfp != rfp { d_fp += 1; bad = true; }
        if cx != rx { d_xss += 1; bad = true; }
        if bad && shown < 15 {
            shown += 1;
            println!("DIFF {:?}: C sqli={cs}/{cfp} xss={cx} | Rust sqli={rs}/{rfp} xss={rx}", String::from_utf8_lossy(&b[..b.len().min(80)]));
        }
    }
    println!(
        "inputs={} (corpus {} + mutations {}) | C: sqli+={} xss+={} | diffs: sqli={} fingerprint={} xss={} | time C={:?} Rust={:?}",
        inputs.len(), corpus.len(), mutations, sqli_pos, xss_pos, d_sqli, d_fp, d_xss, tc, tr
    );
}

fn bench() {
    let corpus: Vec<Vec<u8>> = std::fs::read_to_string("corpus.hex").unwrap().lines().map(hex).collect();
    let bytes: usize = corpus.iter().map(|b| b.len()).sum();
    let t = Instant::now(); let mut n = 0; for b in &corpus { n += c_sqli(b).0 as usize; } let cs = t.elapsed();
    let t = Instant::now(); for b in &corpus { n += c_xss(b) as usize; } let cx = t.elapsed();
    let t = Instant::now(); for b in &corpus { n += r_sqli(b).0 as usize; } let rs = t.elapsed();
    let t = Instant::now(); for b in &corpus { n += r_xss(b) as usize; } let rx = t.elapsed();
    let per = |d: Duration| d.as_nanos() as f64 / corpus.len() as f64;
    println!("corpus={} avg_len={:.0}B | per call ns: C sqli={:.0} xss={:.0} | Rust sqli={:.0} xss={:.0} ({n})",
        corpus.len(), bytes as f64 / corpus.len() as f64, per(cs), per(cx), per(rs), per(rx));
}
