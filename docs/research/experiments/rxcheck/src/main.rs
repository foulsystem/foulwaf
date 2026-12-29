// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Compiles every CRS @rx pattern with regex::bytes and times one match pass.
// Usage: cargo run --release [-- crs_rx.txt]; U=1 enables Unicode mode.
use regex::bytes::RegexBuilder;
use std::time::Instant;

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "../crs_rx.txt".into());
    let src = std::fs::read_to_string(path).unwrap();
    let pats: Vec<&str> = src.lines().collect();
    let (mut ok, mut fail, mut macro_skip) = (0, 0, 0);
    let mut total_heap = 0usize;
    let t = Instant::now();
    let mut compiled = Vec::new();
    for p in &pats {
        if p.contains("%{") {
            macro_skip += 1;
            continue;
        }
        // Coraza wraps with (?sm); ModSecurity uses PCRE_DOTALL|PCRE_DOLLAR_ENDONLY
        let p2 = rewrite(p); let r = RegexBuilder::new(&p2)
            .dot_matches_new_line(true)
            .multi_line(false).unicode(std::env::var("U").is_ok())
            .size_limit(64 << 20)
            .build();
        match r {
            Ok(re) => {
                ok += 1;
                total_heap += p.len();
                compiled.push(re);
            }
            Err(e) => {
                fail += 1;
                let short: String = p.chars().take(120).collect();
                let es = e.to_string();
                let last = es.lines().filter(|l| l.starts_with("error")).collect::<Vec<_>>().join(" | ");
                println!("FAIL: {short}\n   -> {last}");
            }
        }
    }
    println!(
        "patterns={} ok={} fail={} macro(skipped)={} compile_time={:?} src_bytes={}",
        pats.len(), ok, fail, macro_skip, t.elapsed(), total_heap
    );
    // Rough matching throughput: run every regex over a 4KB benign-ish payload.
    let payload: Vec<u8> = "GET /index.php?id=12345&name=john+doe&q=hello%20world HTTP/1.1 Mozilla/5.0 (X11; Linux x86_64) "
        .repeat(40)
        .into_bytes();
    let t = Instant::now();
    let mut hits = 0;
    let iters = 20;
    for _ in 0..iters {
        for re in &compiled {
            if re.is_match(&payload) {
                hits += 1;
            }
        }
    }
    let el = t.elapsed();
    println!("live heap after compile+match: {} KiB", ALLOCATED.load(Ordering::Relaxed) / 1024);
    println!(
        "match: {} regexes x {} bytes x {} iters in {:?} ({:?}/full pass) hits={}",
        compiled.len(), payload.len(), iters, el, el / iters, hits / iters
    );
}


// \x{HH} -> \xHH so that, with Unicode disabled, it denotes a raw byte (PCRE/ModSecurity semantics).
fn rewrite(p: &str) -> String {
    let re = regex::Regex::new(r"\\x\{([0-9a-fA-F]{1,2})\}").unwrap();
    re.replace_all(p, |c: &regex::Captures| format!("\\x{:0>2}", &c[1])).into_owned()
}


use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
struct Counting;
pub static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { ALLOCATED.fetch_add(l.size(), Ordering::Relaxed); unsafe { System.alloc(l) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { ALLOCATED.fetch_sub(l.size(), Ordering::Relaxed); unsafe { System.dealloc(p, l) } }
}
#[global_allocator]
static A: Counting = Counting;
