# Fuzzing

The fuzz targets are native Go fuzz tests. Run one with:

```sh
go test -run '^FuzzFrames$' -fuzz '^FuzzFrames$' -fuzztime=5m ./internal/wire
```

[docs/MAINTAINING.md](docs/MAINTAINING.md#fuzzing) lists the targets.

This module is not part of OSS-Fuzz: the [`quic-go` project](https://github.com/google/oss-fuzz/tree/master/projects/quic-go)
there fuzzes upstream quic-go. In CI, ClusterFuzzLite fuzzes pull requests, with the build in `.clusterfuzzlite`.

## Running the ClusterFuzzLite build locally

The helper script of [`google/oss-fuzz`](https://github.com/google/oss-fuzz) builds a project outside of OSS-Fuzz with
its `--external` option. Run these commands from a local `google/oss-fuzz` checkout (they need Docker).
`.clusterfuzzlite/build.sh` lists the binary names of the fuzz targets (for example, `frame_fuzzer_v2`).

```sh
export DOCKER_DEFAULT_PLATFORM=linux/amd64
export MP_QUIC_GO=<mp_quic_go_dir>
export FUZZ_TARGET=<fuzz_target>
export CORPUS_DIR=corpus/$FUZZ_TARGET

mkdir -p "$CORPUS_DIR"

python3 infra/helper.py pull_images
python3 infra/helper.py build_image --no-pull --external "$MP_QUIC_GO"
python3 infra/helper.py build_fuzzers --sanitizer address --external "$MP_QUIC_GO"
python3 infra/helper.py run_fuzzer --external --corpus-dir="$CORPUS_DIR" "$MP_QUIC_GO" "$FUZZ_TARGET"
```

To reproduce a crash, with the reproducer file of the failed run:

```sh
python3 infra/helper.py reproduce --external "$MP_QUIC_GO" "$FUZZ_TARGET" <reproducer_file>
```
