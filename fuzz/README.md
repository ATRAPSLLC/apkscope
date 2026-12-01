# apkscope fuzz targets

One libFuzzer target per reader, each driving every accessor of what it
parses (`src/lib.rs`), plus `mutate`, which applies structure-aware
mutations (ZIP record fields, DEX header words, prefixes, truncation) to the
clean fixtures it embeds and runs every reader over the result.

| Target | Input |
|---|---|
| `zip`, `axml`, `arsc`, `dex`, `dalvik`, `manifest`, `sign`, `bundle`, `wire`, `profile`, `store` | arbitrary bytes, read by that reader |
| `mutate` | a fixture choice and up to 16 six-byte mutations |

## Layout

- `corpus/<target>`: the local working corpus (not versioned), minimised
  with `-merge=1`. Seed it from the fixtures under `../tests/samples/`, passed
  as an extra corpus directory.
- `regressions/<target>` (versioned): inputs that once crashed, hung or ran
  slowly, each fixed in the crate or in the harness; every one runs in a few
  seconds.

## Running

New inputs go to a directory outside the repository; `corpus/<target>` and
the fixtures are read-only seeds:

```sh
cargo +nightly fuzz build
out=$(mktemp -d)
target/x86_64-unknown-linux-gnu/release/store "$out" corpus/store ../tests/samples/store \
    -max_total_time=600 -rss_limit_mb=2048 -timeout=60
```

Replay the regressions:

```sh
for f in regressions/mutate/*; do target/x86_64-unknown-linux-gnu/release/mutate "$f"; done
for f in regressions/dex/*; do target/x86_64-unknown-linux-gnu/release/dex "$f"; done
```

Minimise into a fresh directory, then replace `corpus/<target>` with it:

```sh
target/x86_64-unknown-linux-gnu/release/store -merge=1 "$out/min" corpus/store "$out"
```
