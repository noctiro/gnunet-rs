# Android SDK package builder

`build-sdk.sh` builds the current Rust static library, JNI shared libraries and
Kotlin API into one release AAR. It stages the [Android project](../README.md)
and common C header under `target/android-sdk/`. The release variant also
supplies a local Maven repository for application builds.

## Requirements and invocation

Use Linux x86_64 or macOS with Bash, Python 3.11 or later, JDK 17, Cargo, rustup,
curl and unzip. Set `JAVA_HOME` and `ANDROID_HOME`. The [SDK profile](../sdk-profile.properties)
defines the minimum and compile APIs, SDK tools, ABIs and Rust targets used by
the builder, Gradle and CI.

```sh
bash platform/android/tools/build-sdk.sh --sdk-packages
bash platform/android/tools/build-sdk.sh --rust-targets
bash platform/android/tools/build-sdk.sh
```

Install the packages and Rust targets printed by the first two commands before
building. The builder verifies the Gradle distribution against the profile's
SHA-256 and runs it with the [staged Gradle project](../build.gradle.kts). The
verified ZIP is kept by digest in the output directory for subsequent builds.
[Gradle checksums](https://gradle.org/release-checksums/) ·
[AGP compatibility](https://developer.android.com/build/releases/agp-9-5-0-release-notes#compatibility)

Use `--preflight-gradle` to configure the staged SDK with Gradle `help` before
compiling the native targets. This catches plugin resolution failures early;
it does not resolve all consumer dependencies. CI enables it unless the shared
SDK and consumer dependency cache is an exact match. Only successful default
branch builds populate this cache. The consumer still uses the Maven ZIP from
the current build. If Maven Central returns HTTP 429, check `gradle-preflight.log`
or `aar.log` and retry the failed job after the limit clears.

Set `GNUNET_ANDROID_OUTPUT` to choose another output directory and
`GNUNET_ANDROID_BUILD_JOBS` to choose positive Cargo/Gradle concurrency; its
default is one. Logs and intermediate files remain in the output directory.

To include trusted peers, follow the [SDK bootstrap contract](../../sdk/README.md#bootstrap-hellos).

## Artifact checks

CI adds `--check-image-products` to check the [system image binaries](../../../tools/xtask/node/README.md#stage-a-system-image-input)
for each ABI with the same NDK toolchain.

The builder verifies ABI, JNI linkage, 16 KiB alignment for 64-bit ELF load
segments, bundled resources and Maven runtime metadata. The Maven version
follows the Rust SDK crate version.

- `gnunet-node-android-maven.zip` contains the Maven repository under `maven/`,
  alongside `LICENSE` and `NOTICE.md`.
- `gnunet-node-android.aar` contains the verified release variant.
- `artifact.json` records the profile, Maven coordinate and SHA-256 of each artifact.

Use `build-sdk.sh --verify-consumer` to build a Java app from the Maven ZIP.
The app disables built-in Kotlin so the SDK publication must supply its Kotlin
runtime. The check also requires the exact JNI libraries, uncompressed with
[16 KiB alignment](https://developer.android.com/guide/practices/page-sizes).
`--verify-consumer-runtime` also checks listening, port release and same-identity
outbound restart on a managed emulator, using a supported 64-bit ABI. It requires
the emulator, platform tools, system image and hardware acceleration. CI uses
`--verify-ci-consumer-runtime` to require the API and ABI in the SDK profile.
On a clean checkout, add `--retain-replay` to export the APKs and runtime results under
`build.*/consumer/evidence/` in the output directory. See the
[release criteria](../../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification)
for device checks.

## Replay the CI evidence

Use a strict Quality run or a manual Android native SDK run with
`retain-replay` enabled.
Download and extract `node-sdk-android` and `node-sdk-android-consumer` from
the same [Android CI run](../../../.github/workflows/android-sdk.yml). Copy
the consumer receipt SHA-256 from that job's summary. From the clean candidate
checkout, replay the uploads with Python 3.11 or later and Git:

```sh
python3 -B platform/android/tools/replay_consumer.py \
  --publication /path/to/node-sdk-android/artifact.json \
  --evidence /path/to/node-sdk-android-consumer \
  --revision "$candidate_commit" --receipt-sha256 "$ci_receipt_sha256"
```

Replay verifies the AAR inside the Maven ZIP and checks the retained runtime
results without building or running the app. To publish or use the standalone
AAR, add `--output-aar /path/to/gnunet-node-android.aar` to write the verified
bytes to a new file.
