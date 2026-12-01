//! Times the DEX harness natively on the files given.
fn main() {
    for p in std::env::args().skip(1) {
        let d = std::fs::read(&p).unwrap();
        let t = std::time::Instant::now();
        for _ in 0..10 {
            apkscope_fuzz::exercise_dex(&d);
        }
        println!("{p}: {:?} per run", t.elapsed() / 10);
    }
}
