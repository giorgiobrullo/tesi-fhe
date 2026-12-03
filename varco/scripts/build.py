#!/usr/bin/env python3
"""Build the server, the trusted client library with its UniFFI bindings, and the iOS and Android apps."""
import argparse
from functools import lru_cache
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
LIB = "varco_client"
# An explicit CARGO_TARGET_DIR is honoured; otherwise artifacts stay under build/cargo.
CARGO_TARGET = Path(os.environ.get("CARGO_TARGET_DIR") or BUILD / "cargo")
CLIENT = ROOT / "client"


def run(command, **kwargs):
    print("+ " + " ".join(map(str, command)), flush=True)
    return subprocess.run(list(map(str, command)), check=True, **kwargs)


@lru_cache(maxsize=1)
def rust_toolchain():
    """Use one rustup toolchain even when Homebrew Rust precedes its shims."""
    rustup = shutil.which("rustup")
    if not rustup:
        candidate = Path.home() / ".cargo" / "bin" / "rustup"
        if candidate.is_file():
            rustup = str(candidate)
    if not rustup:
        raise SystemExit("rustup mancante: installare una toolchain Rust gestita da rustup.")
    active = subprocess.check_output(
        [rustup, "show", "active-toolchain"], cwd=ROOT, text=True
    ).split()
    if not active:
        raise SystemExit("Nessuna toolchain Rust attiva; configurarla con rustup.")
    toolchain = {"rustup": rustup, "name": active[0]}
    for tool in ["cargo", "rustc", "rustdoc"]:
        toolchain[tool] = subprocess.check_output(
            [rustup, "which", "--toolchain", active[0], tool], cwd=ROOT, text=True
        ).strip()
    return toolchain


def cargo_environment():
    toolchain = rust_toolchain()
    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "1")
    env.setdefault("RAYON_NUM_THREADS", "1")
    env["CARGO_TARGET_DIR"] = str(CARGO_TARGET)
    env["RUSTUP_TOOLCHAIN"] = toolchain["name"]
    env["CARGO"] = toolchain["cargo"]
    env["RUSTC"] = toolchain["rustc"]
    env["RUSTDOC"] = toolchain["rustdoc"]
    env["PATH"] = str(Path(toolchain["cargo"]).parent) + os.pathsep + env.get("PATH", "")
    return env


def cargo(arguments, target=None):
    command = [rust_toolchain()["cargo"], *arguments, "--manifest-path", ROOT / "Cargo.toml"]
    if target:
        command += ["--target", target]
    if (ROOT / "Cargo.lock").is_file():
        command += ["--locked"]
    return run(command, cwd=ROOT, env=cargo_environment())


def host_library():
    suffix = ".dylib" if sys.platform == "darwin" else ".dll" if os.name == "nt" else ".so"
    prefix = "" if os.name == "nt" else "lib"
    return CARGO_TARGET / "release" / (prefix + LIB + suffix)


def build_core():
    cargo(["build", "--release", "--package", "varco-client", "--lib"])


def bindings(languages=("swift", "kotlin")):
    # Cargo performs the incremental check. Existence alone could reuse metadata
    # from an older API while compiling a newer library for the phone.
    build_core()
    library = host_library()
    if not library.is_file():
        raise SystemExit(f"Libreria host non prodotta: {library}")
    destinations = {"swift": ROOT / "ios" / "Varco" / "Generated",
                    "kotlin": ROOT / "android" / "app" / "src" / "main" / "java"}
    destinations = {language: destinations[language] for language in languages}
    bindgen = os.environ.get("VARCO_UNIFFI_BINDGEN")
    for language, destination in destinations.items():
        destination.mkdir(parents=True, exist_ok=True)
        # This interface has no external UniFFI types and supplies its own config.
        # Workspace-only metadata avoids fetching dependencies for unused targets.
        arguments = ["generate", "--library", library, "--metadata-no-deps",
                     "--language", language, "--out-dir", destination]
        config = CLIENT / "uniffi.toml"
        if config.is_file():
            arguments += ["--config", config]
        # UniFFI invokes cargo metadata internally; its cwd must contain Cargo.toml.
        if bindgen:
            run([bindgen, *arguments], cwd=ROOT, env=cargo_environment())
        else:
            # The CLI is built for the host, never for the phone.
            command = [rust_toolchain()["cargo"], "run", "--release", "--manifest-path", ROOT / "Cargo.toml",
                       "--package", "varco-client", "--features", "bindgen", "--bin", "uniffi-bindgen"]
            if (ROOT / "Cargo.lock").is_file():
                command += ["--locked"]
            run([*command, "--", *arguments],
                env=cargo_environment(), cwd=ROOT)
        if language == "swift":
            maps = [p for p in destination.glob("*.modulemap") if p.name != "module.modulemap"]
            if len(maps) != 1:
                raise SystemExit("Modulemap Swift UniFFI non univoco.")
            shutil.copy2(maps[0], destination / "module.modulemap")


def require_targets(*targets, install=False):
    toolchain = rust_toolchain()
    query = [toolchain["rustup"], "target", "list", "--toolchain", toolchain["name"], "--installed"]
    installed = subprocess.check_output(query, cwd=ROOT, text=True).split()
    missing = [target for target in targets if target not in installed]
    if missing and install:
        run([toolchain["rustup"], "target", "add", "--toolchain", toolchain["name"], *missing], cwd=ROOT)
        installed = subprocess.check_output(query, cwd=ROOT, text=True).split()
        missing = [target for target in targets if target not in installed]
    if missing:
        raise SystemExit("Target Rust mancanti nella toolchain " + toolchain["name"] +
                         ". Ripetere con --install-targets oppure eseguire: rustup target add --toolchain " +
                         toolchain["name"] + " " + " ".join(missing))


def project_team_settings(project):
    """Read existing per-configuration signing choices without editing the project."""
    content = json.loads(subprocess.check_output(
        ["plutil", "-convert", "json", "-o", "-", project], text=True
    ))
    objects = content["objects"]
    settings = {}
    for owner in objects.values():
        kind = owner.get("isa")
        if kind not in ["PBXProject", "PBXNativeTarget"]:
            continue
        scope = (kind, owner.get("name", ""))
        configuration_list = objects[owner["buildConfigurationList"]]
        for identifier in configuration_list["buildConfigurations"]:
            configuration = objects[identifier]
            team = configuration.get("buildSettings", {}).get("DEVELOPMENT_TEAM")
            settings[(*scope, configuration["name"])] = (
                identifier, str(team) if team is not None else None
            )
    return settings


def generate_ios_project():
    project_directory = ROOT / "ios" / "Varco.xcodeproj"
    project = project_directory / "project.pbxproj"
    previous_teams = ({key: value for key, value in project_team_settings(project).items()
                       if value[1] is not None} if project.is_file() else {})
    if project_directory.exists():
        history = BUILD / "ios" / "history" / ("projectgen-" + uuid.uuid4().hex)
        history.mkdir(parents=True)
        shutil.copytree(project_directory, history / project_directory.name)
        print(f"Progetto Xcode precedente conservato in {history}", flush=True)
    run(["xcodegen", "generate", "--spec", ROOT / "ios" / "project.yml"], cwd=ROOT / "ios")
    if not previous_teams:
        return
    current_teams = project_team_settings(project)
    text = project.read_text()
    for key, (_, team) in previous_teams.items():
        if key not in current_teams:
            raise SystemExit(f"Configurazione di firma non ritrovata dopo XcodeGen: {key}")
        identifier = current_teams[key][0]
        pattern = re.compile(r"(?ms)(^\t\t" + re.escape(identifier) +
                             r" /\*[^\n]*\*/ = \{\n)(.*?)(^\t\t\};)")
        match = pattern.search(text)
        if not match:
            raise SystemExit(f"Configurazione Xcode non identificata: {identifier}")
        value = json.dumps(team)
        body, count = re.subn(r"(?m)^([ \t]*DEVELOPMENT_TEAM = )[^\n]*;[ \t]*$",
                             lambda m: m.group(1) + value + ";", match.group(2))
        if count == 0:
            body, count = re.subn(r"(?m)^([ \t]*)buildSettings = \{$",
                                 lambda m: m.group(0) + "\n" + m.group(1) +
                                 "\tDEVELOPMENT_TEAM = " + value + ";", body)
        if count != 1:
            raise SystemExit(f"Impossibile preservare il Team di firma: {key}")
        text = text[:match.start(2)] + body + text[match.end(2):]
    project.write_text(text)
    restored = project_team_settings(project)
    if any(restored.get(key, (None, None))[1] != value[1] for key, value in previous_teams.items()):
        raise SystemExit("Verifica del Team di firma dopo XcodeGen fallita; vedere la copia in history/.")


def build_ios(install_targets=False, skip_models=False):
    if sys.platform != "darwin":
        raise SystemExit("La compilazione iOS richiede macOS e Xcode.")
    targets = ["aarch64-apple-ios", "aarch64-apple-ios-sim"]
    require_targets(*targets, install=install_targets)
    if skip_models:
        # The resource folder must exist; the app then runs without local models.
        (ROOT / "ios" / "Varco" / "Models").mkdir(parents=True, exist_ok=True)
    else:
        run([sys.executable, ROOT / "scripts" / "prepare_models.py", "--package-dir",
             ROOT / "ios" / "Varco" / "Models"])
    bindings(("swift",))
    for target in targets:
        cargo(["build", "--release", "--package", "varco-client", "--lib"], target)
    headers = BUILD / "ios" / "headers"
    headers.mkdir(parents=True, exist_ok=True)
    generated = ROOT / "ios" / "Varco" / "Generated"
    for file in generated.glob("*.h"):
        shutil.copy2(file, headers / file.name)
    modulemap = generated / "module.modulemap"
    if not modulemap.is_file():
        raise SystemExit("Atteso un modulemap UniFFI Swift generato dalla libreria reale.")
    shutil.copy2(modulemap, headers / "module.modulemap")
    framework = BUILD / "ios" / "VarcoCore.xcframework"
    attempt = BUILD / "ios" / ("xcframework-stage-" + uuid.uuid4().hex)
    attempt.mkdir(parents=True)
    new_framework = attempt / "VarcoCore.xcframework"
    command = ["xcodebuild", "-create-xcframework"]
    for target in targets:
        command += ["-library", CARGO_TARGET / target / "release" / ("lib" + LIB + ".a"), "-headers", headers]
    command += ["-output", new_framework]
    run(command)
    if framework.exists():
        history = BUILD / "ios" / "history" / uuid.uuid4().hex
        history.mkdir(parents=True)
        framework.rename(history / framework.name)
    new_framework.rename(framework)
    generate_ios_project()
    print("Aprire ios/Varco.xcodeproj, scegliere il proprio Team e un dispositivo.")


def ndk_directory():
    explicit = os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK_ROOT")
    if explicit:
        return Path(explicit)
    sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / "Library" / "Android" / "sdk"))
    candidates = sorted((sdk / "ndk").glob("*")) if (sdk / "ndk").is_dir() else []
    if not candidates:
        raise SystemExit("NDK Android mancante: installarlo con SDK Manager e impostare ANDROID_NDK_HOME.")
    return candidates[-1]


def build_android(install_targets=False):
    """The library for arm64 phones, the Kotlin binding and a debug APK; the models are staged by Gradle."""
    target = "aarch64-linux-android"
    require_targets(target, install=install_targets)
    ndk = ndk_directory()
    hosts = list((ndk / "toolchains" / "llvm" / "prebuilt").glob("*"))
    if len(hosts) != 1:
        raise SystemExit("Toolchain NDK host non identificata.")
    linker = hosts[0] / "bin" / "aarch64-linux-android26-clang"
    if not linker.is_file():
        raise SystemExit(f"Linker NDK assente: {linker}")
    run([sys.executable, ROOT / "scripts" / "prepare_models.py", "--verify-only"])
    bindings(("kotlin",))
    env = cargo_environment()
    env["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"] = str(linker)
    env["CC_aarch64_linux_android"] = str(linker)
    env["AR_aarch64_linux_android"] = str(hosts[0] / "bin" / "llvm-ar")
    command = [rust_toolchain()["cargo"], "build", "--release", "--manifest-path", ROOT / "Cargo.toml",
               "--package", "varco-client", "--lib", "--target", target]
    if (ROOT / "Cargo.lock").is_file():
        command += ["--locked"]
    run(command, env=env, cwd=ROOT)
    destination = ROOT / "android" / "app" / "src" / "main" / "jniLibs" / "arm64-v8a"
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(CARGO_TARGET / target / "release" / ("lib" + LIB + ".so"), destination / ("lib" + LIB + ".so"))
    run(["./gradlew", "--no-daemon", "--max-workers=1", ":app:assembleDebug"], cwd=ROOT / "android")


def build_server():
    """Build varco-server into build/cargo/release; do not start any worker."""
    cargo(["build", "--release", "--package", "varco-service", "--bin", "varco-server"])


def doctor():
    tools = {name: shutil.which(name) for name in ["cargo", "rustc", "rustup", "xcodebuild", "xcodegen"]}
    targets = []
    selected = None
    toolchain_error = None
    try:
        selected = rust_toolchain()
        probe = subprocess.run([selected["rustup"], "target", "list", "--toolchain",
                                selected["name"], "--installed"], cwd=ROOT,
                               capture_output=True, text=True)
        targets = probe.stdout.split() if probe.returncode == 0 else []
        if probe.returncode:
            toolchain_error = probe.stderr.strip()
    except (subprocess.CalledProcessError, SystemExit) as error:
        toolchain_error = str(error)
    status = {
        "host": platform.platform(), "tools": tools, "selected_rust_toolchain": selected,
        "rust_toolchain_error": toolchain_error, "rust_targets": targets,
        "models_manifest": (ROOT / "models" / "manifest.json").is_file(),
        "detector_asset": (ROOT / "models" / "assets" / "detector.onnx").is_file(),
        "recognition_asset": (ROOT / "models" / "assets" / "recognition.onnx").is_file(),
        "ios_ready_targets": all(t in targets for t in ["aarch64-apple-ios", "aarch64-apple-ios-sim"]),
        "android_ready_target": "aarch64-linux-android" in targets,
        "note": "Prerequisiti soltanto; non attesta compilazione, firma, rete, FHE o funzionamento su telefono.",
    }
    BUILD.mkdir(exist_ok=True)
    (BUILD / "doctor.json").write_text(json.dumps(status, indent=2) + "\n")
    print(json.dumps(status, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["doctor", "core", "bindings", "ios", "android", "test-core", "server"])
    parser.add_argument("--install-targets", action="store_true",
                        help="Installa i target Rust iOS o Android mancanti della toolchain selezionata.")
    parser.add_argument("--skip-models", action="store_true",
                        help="Non preparare i modelli ONNX (solo ios; l'app compila senza).")
    args = parser.parse_args()
    action = args.action
    if args.skip_models and action != "ios":
        parser.error("--skip-models vale soltanto con ios")
    if args.install_targets and action not in ("ios", "android"):
        parser.error("--install-targets vale soltanto con ios e android")
    if action == "test-core":
        cargo(["test", "--package", "varco-client", "--lib"])
    elif action == "ios":
        build_ios(install_targets=args.install_targets, skip_models=args.skip_models)
    elif action == "android":
        build_android(install_targets=args.install_targets)
    else:
        {"doctor": doctor, "core": build_core, "bindings": bindings, "server": build_server}[action]()


if __name__ == "__main__":
    main()
