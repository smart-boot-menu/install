//! Static separation check: `sbm-plan` must never invoke any file-writing or
//! disk-modifying API.

use std::path::Path;

const FORBIDDEN: &[&str] = &[
    "OpenOptions",
    "write_at",
    "create_staged_output",
    "write_small_output",
    "set_len",
    "File::create",
    "fs::write",
    "remove_file",
    "remove_dir",
    "fs::rename",
    "std::fs::rename",
    "Slice::writable",
    "rewrite_entries",
    "write_gpt",
    "esp::build",
    "format_with",
];

#[test]
fn planner_sources_contain_no_write_apis() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0usize;
    for entry in std::fs::read_dir(&src_dir).expect("read src dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        checked += 1;
        let text = std::fs::read_to_string(&path).expect("read source");
        for (line_no, line) in text.lines().enumerate() {
            for token in FORBIDDEN {
                assert!(
                    !line.contains(token),
                    "{}:{} contains forbidden write API `{token}`: {line}",
                    path.display(),
                    line_no + 1
                );
            }
        }
    }
    assert!(
        checked >= 8,
        "expected all planner modules, found {checked}"
    );
}
