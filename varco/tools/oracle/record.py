#!/usr/bin/env python3
"""Run the 53 reference cases against a varco-server binary and record every response.

usage: record.py BINARY KEYDIR OUTDIR [--fixtures FIXTURES.json] [--reuse-probes PROBEDIR]

Generates keys in KEYDIR if it holds no server.key. FIXTURES defaults to fixtures.json next to
this script: probes, galleries and expected codes of the reference cases. Builds uniform galleries of 4, 16, 127 and
128 templates from the fixtures and mixed galleries (thresholds T-40/T+40 alternating) from the
first six cases of the 16 and 127 sets, encrypts each probe once (or reuses PROBEDIR, which must
hold probes encrypted under KEYDIR), and stores the raw /varco response, its X-* headers and the
code decrypted with the client key.
"""
import argparse, hashlib, http.client, json, os, socket, subprocess, time, pathlib


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); return port


def request(port, method, path, body=b"", timeout=600):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    connection.request(method, path, body=body, headers={"Content-Length": str(len(body))})
    response = connection.getresponse(); data = response.read(); headers = dict(response.getheaders())
    connection.close()
    return response.status, headers, data


def score(g, q):
    return sum(x * x for x in g) - 2 * sum(a * b for a, b in zip(g, q))


def expected(gallery, thresholds, q):
    scores = [score(g, q) for g in gallery]
    winner = min(range(len(scores)), key=lambda i: (scores[i], i))
    return winner + 1 if scores[winner] <= thresholds[winner] else 0


def cases(fixtures):
    out = []
    for n in ["4", "16", "127", "128"]:
        for c in fixtures[n]:
            out.append((f"u{n}-{c['name']}", c["gallery"], [c["threshold"]] * len(c["gallery"]), c["probe"], c["expected_code"]))
    for n in ["16", "127"]:
        for c in fixtures[n][:6]:
            g, t = c["gallery"], c["threshold"]
            ts = [t + (40 if i % 2 else -40) for i in range(len(g))]
            out.append((f"m{n}-{c['name']}", g, ts, c["probe"], expected(g, ts, c["probe"])))
    return out


def body_sha256(response):
    header_words = int.from_bytes(response[:8], "little")
    return hashlib.sha256(response[8 * (1 + header_words):]).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary"); parser.add_argument("keydir", type=pathlib.Path); parser.add_argument("outdir", type=pathlib.Path)
    parser.add_argument("--fixtures", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent / "fixtures.json")
    parser.add_argument("--reuse-probes", type=pathlib.Path)
    options = parser.parse_args()
    binary, keydir, outdir = options.binary, options.keydir, options.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    if not (keydir / "server.key").exists():
        subprocess.run([binary, "keygen", str(keydir)], check=True, capture_output=True)
    probedir = options.reuse_probes or (outdir / "probes"); probedir.mkdir(exist_ok=True)
    port = free_port()
    server = subprocess.Popen([binary, "serve", str(port), "512", "273"], env=dict(os.environ, RAYON_NUM_THREADS="16"),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(600):
            try:
                if request(port, "GET", "/stato", timeout=5)[0] == 200: break
            except OSError: time.sleep(0.5)
        status, _, data = request(port, "POST", "/chiave", (keydir / "server.key").read_bytes())
        assert status == 200, (status, data[:300])
        results = []
        for name, gallery, thresholds, probe, want in cases(json.loads(options.fixtures.read_text())):
            status, _, data = request(port, "POST", "/reset"); assert status == 200, (status, data[:200])
            for i, (g, t) in enumerate(zip(gallery, thresholds)):
                status, _, data = request(port, "POST", "/iscrivi", f"id{i}\t{t}\n{' '.join(map(str, g))}".encode())
                assert status == 200, (name, i, status, data[:300])
            probe_file = probedir / f"{hashlib.sha256(json.dumps(probe).encode()).hexdigest()[:16]}.ct"
            if not probe_file.exists():
                (outdir / "p.txt").write_text(" ".join(map(str, probe)))
                subprocess.run([binary, "encrypt", str(keydir), str(outdir / "p.txt"), str(probe_file)], check=True, capture_output=True)
            started = time.time()
            status, headers, out = request(port, "POST", "/varco", probe_file.read_bytes())
            seconds = time.time() - started
            assert status == 200, (name, status, out[:300])
            (outdir / f"{name}.out").write_bytes(out)
            decrypted = subprocess.run([binary, "decrypt", str(keydir), str(outdir / f"{name}.out")], capture_output=True, text=True, check=True)
            code = json.loads(decrypted.stdout.strip().splitlines()[-1])["codice"]
            keep = {k.lower(): v for k, v in headers.items() if k.lower().startswith("x-")}
            results.append({"case": name, "expected": want, "code": code, "body_sha256": body_sha256(out),
                            "bytes": len(out), "seconds": round(seconds, 3), "headers": keep})
            print(name, want, code, keep.get("x-pbs"), round(seconds, 2), flush=True)
    finally:
        server.terminate()
    (outdir / "results.json").write_text(json.dumps(results, indent=1) + "\n")


if __name__ == "__main__":
    main()
