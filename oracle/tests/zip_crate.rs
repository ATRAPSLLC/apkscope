//! apkscope's ZIP reader against the `zip` crate on every archive fixture
//! (and the APKs named by `APKSCOPE_REAL_APK`, when set): entry names in
//! directory order, methods, sizes, CRC-32, and identical data.

use std::io::Read;
use std::path::{Path, PathBuf};

use apkscope::{Limits, Zip};

fn files() -> Vec<PathBuf> {
    let root = apkscope_oracle::samples();
    let mut out = vec![root.join("hello/hello.apk")];
    for e in std::fs::read_dir(root.join("zip")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "zip") {
            out.push(p);
        }
    }
    if let Ok(real) = std::env::var("APKSCOPE_REAL_APK") {
        out.push(PathBuf::from(real));
    }
    out.sort();
    out
}

fn compare(path: &Path) -> usize {
    let bytes = std::fs::read(path).unwrap();
    let ctx = path.display().to_string();
    let ours = Zip::parse(&bytes, &Limits::NONE).unwrap();
    let mut theirs = zip::ZipArchive::new(std::io::Cursor::new(&bytes)).unwrap();
    assert_eq!(ours.len(), theirs.len(), "{ctx}");
    let mut scratch = Vec::new();
    for (i, e) in ours.entries().enumerate() {
        let mut t = theirs.by_index(i).unwrap();
        assert_eq!(e.name(), t.name_raw(), "{ctx}");
        assert_eq!(e.compressed_size(), t.compressed_size(), "{ctx} {}", e.name_str());
        assert_eq!(e.uncompressed_size(), t.size(), "{ctx} {}", e.name_str());
        assert_eq!(e.crc32(), t.crc32(), "{ctx}");
        assert_eq!(e.method().raw(), match t.compression() {
            zip::CompressionMethod::Stored => 0,
            zip::CompressionMethod::Deflated => 8,
            other => panic!("{other:?}"),
        }, "{ctx}");
        let mut want = Vec::new();
        t.read_to_end(&mut want).unwrap();
        let read = ours.read(&e, &mut scratch, &Limits::NONE).unwrap();
        assert_eq!(&*read.data, &want[..], "{ctx} {}", e.name_str());
        assert!(read.crc_matches, "{ctx}");
    }
    ours.len()
}

#[test]
fn apkscope_agrees_with_the_zip_crate() {
    let total: usize = files().iter().map(|f| compare(f)).sum();
    assert!(total >= 24, "{total}");
}
