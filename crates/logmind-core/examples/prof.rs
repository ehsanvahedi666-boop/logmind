use logmind_core::analyzers::registry;
use logmind_core::input::SourceFile;
fn main() {
    let p = std::env::args().nth(1).unwrap();
    let f = SourceFile::from_bytes(&p, None, std::fs::read(&p).unwrap(), None);
    for a in registry() {
        if !a.supports(&f) {
            continue;
        }
        let t = std::time::Instant::now();
        let n = a.analyze(&f).len();
        println!(
            "{:<12} {:>6} findings {:>8} ms",
            a.id(),
            n,
            t.elapsed().as_millis()
        );
    }
}
