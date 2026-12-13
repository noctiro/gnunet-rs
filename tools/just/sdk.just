set default-list
set positional-arguments
set working-directory := '../..'

[doc('Build the Android SDK and optionally verify its Maven consumer')]
android *args:
    @exec bash platform/android/tools/build-sdk.sh "$@"

[doc('Build Apple libraries or the standalone GNS client')]
apple *args:
    @exec sh platform/apple/build-sdk.sh "$@"

[doc('Verify an Apple SDK archive with its consumer')]
apple-consumer +args:
    @exec bash tools/ci/sdk-consumers/apple/verify.sh "$@"

[doc('Build OpenHarmony libraries or list --abis and --rust-targets')]
openharmony *args:
    @exec sh platform/openharmony/build-sdk.sh "$@"

[doc('Build the independent OpenHarmony consumer HAP')]
openharmony-consumer +args:
    @exec python3 -B tools/ci/sdk-consumers/openharmony/verify_consumer.py "$@"
