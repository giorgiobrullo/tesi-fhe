# Varco trusted client

The crate `varco-client` exports the `varco_client` library with UniFFI 0.30 (Swift module `VarcoCore`). It uses TFHE-rs **1.8.1** and shares the wire format with the server through `varco-wire`, so probes, responses and key files follow `binding/CONTRACT.json`.

The public API is synchronous; call it on a background task, never on the UI thread:

- `generate_keypair(directory)` produces a new private `client.key`, real evaluation `server.key`, and `pair.json` provenance manifest locally. It atomically renames a private staging directory only after all files are complete; the target must be absent or empty. It refuses to replace existing keys and preserves a failed staging directory for diagnosis. The bundle is about 307 MB; mobile RAM, generation time and platform compatibility need measurement.
- `MobileClient(directory)` imports all three files from trusted setup, validates the bound secret, and streams SHA256 over both key files against the required manifest. `key_info()` gives paths, sizes and the expected public fingerprint. Upload **only** `server.key`.
- `quantize_embeddings(raw_float32_rows, frame_count, scale)` normalizes every frame, averages and normalizes, then applies ties-to-even quantization and existing admission checks. Input is raw ONNX output, row major, 512 values per frame.
- `prepare_request(vector, status_json)` validates `/stato` against the local contract, public plan, operation ledger and local evaluation-key fingerprint. It stores one internal gallery snapshot and returns a handle and genuine GLWE bytes.
- `complete_response(handle, ciphertext, headers_json)` consumes that handle, verifies HTTP bindings and ciphertext gallery/profile/geometry, then decrypts the three LWE digits and returns `0/ID`. No identity is released before those checks.
- `cancel_request(handle)` releases a pending operation after a transport error. Completion errors also consume the handle.
- `protocol_info_json()` gives the exact local runtime config. The quantization scalar is the field **`scala`**.

Native apps own camera/model execution, protected storage and HTTPS transport. The FFI contains no network stack, telemetry or secret-upload function. The manifest binds file hashes and circuit metadata to the output of a trusted setup; it prevents accidental mixing, not malicious fabrication of a claimed pairing. It is not a mathematical proof that two independently supplied keys belong together. Provision the whole three-file family from known trusted generation or generate it on device; arbitrary two-file import is rejected.

## Build and binding generation

From the repository root:

```sh
cargo build --release --package varco-client
cargo run --release --package varco-client --features bindgen --bin uniffi-bindgen -- generate --library target/release/libvarco_client.dylib --language swift --config client/uniffi.toml --out-dir ios/Varco/Generated
cargo test --package varco-client --lib
```

`python3 scripts/build.py ios` runs these steps and builds the XCFramework for the app.

The canonical crate enables the `bindings` feature by default. Crypto/protocol code can also be checked with that feature disabled. Cargo still needs dependency-index metadata for the optional UniFFI dependency. 

`varco-client` (the binary) is a local integration harness. It supports `protocol`, `keygen DIRECTORY`, and `roundtrip DIRECTORY http://127.0.0.1:PORT VECTOR.json`; an optional bearer token for a gateway is read from `VARCO_TOKEN`. The harness refuses remote cleartext URLs; the apps use native HTTPS.

The original wire carries gallery/circuit/key bindings but no per-query nonce or proof of correct server evaluation. A pending local handle prevents UI snapshot confusion and double completion; it does not add cryptographic freshness or malicious-server security. Finite crypto checks and successful host builds do not establish a formal failure probability or mobile performance. Mobile detector/alignment/model numerical parity must be checked separately.
