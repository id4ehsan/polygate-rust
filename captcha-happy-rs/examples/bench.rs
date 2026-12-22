//! Rust-only micro-bench for the pure surface (no JS comparison possible:
//! happy-dom is not installed offline and the pure functions are not
//! exported from captcha-happy.ts, so rust-anything record/diff/bench cannot
//! run on this unit — see README.md).
use captcha_happy_rs::*;
use std::hint::black_box;
use std::time::Instant;

fn bench(name: &str, iters: u32, mut f: impl FnMut()) {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let ns = start.elapsed().as_nanos() as f64 / iters as f64;
    println!("{name}: {ns:.1} ns/op ({iters} iters)");
}

fn main() {
    let fp = generate_fingerprint();
    bench("sniff_mime", 200_000, || {
        black_box(sniff_mime("https://o.alicdn.com/a/b.js?v=1"));
    });
    bench("inject_request_headers", 50_000, || {
        black_box(inject_request_headers(
            &fp,
            "POST",
            "https://captcha-open.example/verify",
        ));
    });
    bench("sha1_hex(url)", 50_000, || {
        black_box(codec::sha1_hex(
            b"https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js",
        ));
    });
    let pe = "55==A?(f=r[n++],l=e.pop(),h=e.pop(),o=[],v(f).forEach(function(){o.unshift(e.pop())}),p=null===h?l.apply(loc,o):h[l].apply(h,o),r[n++]&&e.push(p)):";
    bench("patch_pe_bundle(match)", 50_000, || {
        black_box(patch_pe_bundle(
            pe.as_bytes(),
            "https://g.alicdn.com/dynamicJS/a/pe.001.js",
            true,
        ));
    });
    bench("polyfill_manifest", 10_000, || {
        black_box(polyfill_manifest(&fp));
    });
    bench("dom parse SOLVER_HTML", 20_000, || {
        black_box(dom::parse_html(SOLVER_HTML));
    });
}
