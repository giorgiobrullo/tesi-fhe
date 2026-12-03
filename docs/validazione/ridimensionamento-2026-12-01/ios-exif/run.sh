#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
udid=${1:-A3055554-B6D7-4EE6-8748-C51190AD958B}
work="$root/tmp/native-originals-ios-exif-20261201"
python3 "$here/prepare.py"
cd "$root/varco/ios/ParityHarness"
cache=$(find "$HOME/Library/Developer/Xcode/DerivedData" -path '*/SourcePackages/artifacts/onnxruntime/onnxruntime/onnxruntime.xcframework' -print -quit)
test -d "$cache"
mkdir -p Vendor
ln -sfn "$cache" Vendor/onnxruntime.xcframework
ln -sfn "$root/varco/ios/Packages/onnxruntime/objectivec" Vendor/ort-objectivec
ln -sfn "$root/varco/build/ios/VarcoCore.xcframework" Vendor/VarcoCore.xcframework
TEST_RUNNER_PARITY_JOB="$work/job.json" xcodebuild test -scheme ParityHarness -destination "platform=iOS Simulator,id=$udid" -derivedDataPath "$work/build" -parallel-testing-enabled NO -configuration Debug -skipPackagePluginValidation -only-testing:AppChainParityTests/AppChainParityTests/testParityJob
