#!/bin/sh
# Runs a parity job through the app's embedding chain in the iOS simulator.
#   ios/ParityHarness/run.sh JOB.json [SIMULATOR_UDID]
# Needs build/ios/VarcoCore.xcframework and ios/Varco/{Generated,Models} from
# `python3 scripts/build.py ios`, and the onnxruntime 1.20.0 package already resolved by Xcode
# for the app (the harness reuses that cache and downloads nothing).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
job=$1
udid=${2:-051651CF-A9D0-4AE4-B44D-922C4EE86E2F}

packages=$(ls -d "$HOME"/Library/Developer/Xcode/DerivedData/Varco-*/SourcePackages 2>/dev/null | head -n 1)
[ -n "$packages" ] || { echo "onnxruntime package cache not found: build the app in Xcode once" >&2; exit 1; }
mkdir -p "$here/Vendor"
ln -sfn "$packages/artifacts/onnxruntime-swift-package-manager/onnxruntime/onnxruntime.xcframework" "$here/Vendor/onnxruntime.xcframework"
ln -sfn "$packages/checkouts/onnxruntime-swift-package-manager/objectivec" "$here/Vendor/ort-objectivec"
ln -sfn "$root/build/ios/VarcoCore.xcframework" "$here/Vendor/VarcoCore.xcframework"

cd "$here"
TEST_RUNNER_PARITY_JOB="$job" xcodebuild test \
    -scheme ParityHarness \
    -destination "platform=iOS Simulator,id=$udid" \
    -derivedDataPath "$root/build/parity-harness" \
    -configuration Debug \
    -skipPackagePluginValidation \
    -only-testing:AppChainParityTests/AppChainParityTests/testParityJob
