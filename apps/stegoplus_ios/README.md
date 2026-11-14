# StegoPlus for iOS (Phase 2A scaffold)

A minimal SwiftUI iPhone app on top of the Rust StegoPlus core.

- **Hide:** pick a photo from Photos or Files → it is converted to PNG →
  enter a message and passphrase → the Rust engine encrypts and embeds the
  message → save the PNG in Files (for example *On My iPhone*).
- **Reveal:** pick an encrypted PNG from Files → enter the passphrase → the
  hidden message is shown.

> **Status:** source code and build scaffolding only. None of this has been
> compiled with Xcode or run on a device yet. See [Unverified](#unverified).

## Layout

```
crates/stegoplus_core/include/
  stegoplus.h            C header for the Rust FFI (matches src/ffi.rs)
  module.modulemap       lets Swift `import StegoPlusCore`
apps/stegoplus_ios/
  scripts/build-rust-ios.sh  builds the Rust library for iOS → build/StegoPlusCore.xcframework
  Sources/
    StegoPlusApp.swift   @main app, tab bar, Files read helper
    HideView.swift       Hide workflow
    RevealView.swift     Reveal workflow
    StegoCore.swift      Swift wrapper over the C ABI (pointers, codes, stgplus_free)
    ImageConversion.swift  HEIC/JPEG/... → PNG cover via ImageIO
    PNGDocument.swift    writes the stego PNG bytes verbatim for .fileExporter
```

The Xcode project (`StegoPlus.xcodeproj`) is **not** in the repo yet. You
create it once on the Mac (step 3) and can commit it afterwards.

## How the Rust core is integrated

1. `libstegoplus_core.a` (Rust `staticlib`) is built for `aarch64-apple-ios`
   (device) and `aarch64-apple-ios-sim` (Apple-silicon Simulator).
2. Both are wrapped with the headers into `StegoPlusCore.xcframework`.
3. The app links the xcframework statically (nothing is embedded at runtime).
   Swift imports it as the `StegoPlusCore` module.
4. `StegoCore.swift` is the only Swift file that touches C pointers. It:
   - passes `Data` / passphrase bytes as borrowed `(pointer, length)` pairs;
   - receives `(uint8_t *, size_t)` outputs, copies them into Swift `Data`,
     and always calls `stgplus_free(ptr, len)` exactly once (a no-op on
     error, where the core guarantees `NULL, 0`);
   - maps return codes `0 / -1 / -2 / -3 / -4` to `StegoCoreError`;
   - wipes its own passphrase byte copy with `memset_s`.
5. All engine calls and image conversion run in `Task.detached`, off the main
   thread. scrypt plus a full-resolution PNG decode and encode can take
   seconds.

### Rules that protect the hidden data

- The stego PNG returned by Rust is written **byte-for-byte** through
  `.fileExporter`. It never passes through `UIImage`, ImageIO, or Photos.
- Reveal reads the PNG **only from Files**, as raw bytes.
- Only the *cover* is converted (HEIC/JPEG → PNG). EXIF orientation is applied
  to the pixels, and metadata (including GPS) is dropped.
- Sending the PNG through Messages, Mail, social apps or the Photos library can
  recompress it and destroy the payload. Share it as a file.

## First build on an iPhone 13: exact steps

You need a Mac with Xcode 15 or later (Xcode 16+ recommended), the iPhone 13
with a USB cable, and a free Apple ID.

### 1. Install the Rust toolchain (on the Mac)

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
xcode-select --install          # if command line tools are missing
```

### 2. Build the Rust library and xcframework

```sh
cd stegoplus_skeleton
apps/stegoplus_ios/scripts/build-rust-ios.sh
```

The script adds the two iOS Rust targets, builds them in release mode, prints
the `native-static-libs` the library needs, and creates
`apps/stegoplus_ios/build/StegoPlusCore.xcframework`. It ends by listing
`_stgplus_encrypt_embed_png`, `_stgplus_extract_decrypt_png` and
`_stgplus_free`; check that all three appear.

The deployment target defaults to 16.0. If you change it in Xcode, rebuild
with the same value, for example `IPHONEOS_DEPLOYMENT_TARGET=17.0 …/build-rust-ios.sh`.

### 3. Create the Xcode project

1. Xcode → **File → New → Project… → iOS → App**.
2. Product Name `StegoPlus`. Team: leave for now. Organization Identifier:
   something unique to you, such as `com.yourname`. Interface **SwiftUI**.
   Language **Swift**. Storage **None**. Untick tests.
3. Save it **in `apps/stegoplus_ios/`** and untick "Create Git repository"
   (the repo already exists). You get `apps/stegoplus_ios/StegoPlus.xcodeproj`
   and a generated `apps/stegoplus_ios/StegoPlus/` folder.
4. In the generated `StegoPlus/` group, delete `ContentView.swift` and
   `StegoPlusApp.swift` (Move to Trash). Keep `Assets.xcassets`.
5. Drag the six files from `apps/stegoplus_ios/Sources/` into the project
   navigator. In the dialog, **untick "Copy items if needed"**, choose
   "Create groups", and tick the `StegoPlus` target.

### 4. Link the Rust xcframework

1. Select the **StegoPlus target → General → Frameworks, Libraries, and
   Embedded Content → + → Add Other… → Add Files…** and pick
   `apps/stegoplus_ios/build/StegoPlusCore.xcframework`.
2. Set its Embed column to **Do Not Embed** (it is a static library).
3. If the script printed native libs beyond `-lSystem -lc -lm`, add them under
   **Build Settings → Other Linker Flags** (for example `-framework Security`
   or `-liconv`).

### 5. Build settings

Under **StegoPlus target → Build Settings**:

| Setting | Value | Why |
|---|---|---|
| iOS Deployment Target | `16.0` | `PhotosPicker` needs iOS 16; must match the Rust build |
| Swift Language Version | `Swift 5` | the code is written for Swift 5 mode |
| Default Actor Isolation (Xcode 26+ only) | `nonisolated` | otherwise `StegoCore` becomes main-actor and work runs on the UI thread |
| Supported Destinations | iPhone (optional) | |

### 6. Info.plist (recommended, not required)

To give the app its own folder under **Files → On My iPhone → StegoPlus**, add
these to the target's **Info** tab:

| Key | Type | Value |
|---|---|---|
| `UIFileSharingEnabled` (Application supports iTunes file sharing) | Boolean | YES |
| `LSSupportsOpeningDocumentsInPlace` (Supports opening documents in place) | Boolean | YES |

No privacy usage strings are needed. `PhotosPicker` runs out of process and
needs no Photos permission. The document picker needs no entitlements. No
iCloud or network capabilities are used.

### 7. Sign with a free Apple account

1. **Xcode → Settings → Accounts → +** → Apple ID → sign in.
2. **StegoPlus target → Signing & Capabilities**: tick *Automatically manage
   signing*, Team = *Your Name (Personal Team)*. If the Bundle Identifier is
   taken, change it to something unique.
3. Do not add capabilities. Free accounts cannot use many of them, and this
   app needs none.

### 8. Install on the iPhone 13

1. Connect the iPhone by USB, unlock it, and tap **Trust This Computer**.
2. On the iPhone: **Settings → Privacy & Security → Developer Mode → On**. The
   phone restarts; confirm the prompt after it boots. The Developer Mode
   option appears only after Xcode has seen the device once.
3. In Xcode, pick the iPhone as the run destination and press **Run (⌘R)**.
4. On first launch iOS blocks the app. Go to **Settings → General → VPN &
   Device Management → (your Apple ID) → Trust**, then open the app again.

Free-account limits: the install **expires after 7 days** (re-run from Xcode
to renew). There is a limit of 3 sideloaded apps per device and 10 App IDs
per 7 days.

### 9. On-device acceptance checklist

- [ ] Hide using a HEIC from Photos. The saved PNG appears in Files and is upright.
- [ ] Hide using a JPEG from Files.
- [ ] Save to *On My iPhone* (app folder, or any folder there).
- [ ] Reveal the saved PNG with the right passphrase and get the exact text.
- [ ] Wrong passphrase gives an error and shows no text.
- [ ] A message larger than the shown capacity is rejected before encrypting.
- [ ] The UI stays responsive (spinner animates) during encrypt and decrypt.
- [ ] Interoperability: a PNG from the iPhone reveals with the desktop or CLI
      app, and the other way round.
- [ ] Airplane mode: everything still works.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `No such module 'StegoPlusCore'` | xcframework not linked to the target (step 4), or the headers lack `module.modulemap`. Fallback: add a bridging header containing `#include "stegoplus.h"`, set *Objective-C Bridging Header* to it, add `crates/stegoplus_core/include` to *Header Search Paths*, and remove `import StegoPlusCore`. |
| `Undefined symbols: _stgplus_…` | xcframework missing from "Frameworks, Libraries…", or built for the wrong platform. |
| Undefined system symbols (e.g. `_SecRandomCopyBytes`, `_iconv…`) | Add the printed `native-static-libs` to *Other Linker Flags*. |
| "built for newer iOS version" linker warnings | Rebuild Rust with `IPHONEOS_DEPLOYMENT_TARGET` equal to the app's target. |
| Simulator build fails on an Intel Mac | Only `aarch64-apple-ios-sim` is built. Add `x86_64-apple-ios` and `lipo` it with the sim slice, or test on the device. |
| "Untrusted Developer" | Step 8.4. |
| App stops launching after a week | Free provisioning expired; run from Xcode again. |

## Unverified

Nothing below has been checked, because no Mac or Xcode was available:

- Compilation of all Swift sources and their SDK API availability on iOS 16
  (`PhotosPicker`, `fileImporter`/`fileExporter`, `onChange(of:perform:)`,
  which is deprecated but still functional on iOS 17+).
- Swift import of `stegoplus.h` through the xcframework's `module.modulemap`.
- Cross-compiling the Rust core for `aarch64-apple-ios`. This includes
  `zstd-sys`, which compiles C with Xcode's clang, and the exact
  `native-static-libs` list.
- `xcodebuild -create-xcframework` output and Xcode linking.
- Signing with a Personal Team, Developer Mode, and device trust flow.
- iPhone Files behaviour: security-scoped access for *On My iPhone*, whether
  the app folder appears with the Info.plist keys, `.fileExporter` behaviour.
- `PhotosPicker.loadTransferable(type: Data.self)` returning original HEIC
  bytes, and ImageIO HEIC → PNG conversion and orientation.
- Memory and time for 12 MP photos (≈ 48 MB RGBA buffer in Rust, plus scrypt
  ≈ 32 MB), and UI responsiveness on an iPhone 13.

Verified on Linux only: `stegoplus.h` compiles with
`-Wall -Wextra -Werror -pedantic`, links against the Linux `x86_64`
`libstegoplus_core.a`, and passes a C round-trip and error-code smoke test.
