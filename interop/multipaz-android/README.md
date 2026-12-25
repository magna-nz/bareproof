# Multipaz on an Android phone

A small app that runs the published [Multipaz](https://github.com/openwallet-foundation/multipaz) 0.103.0 on a
real phone, against our own issuer and sites. **It is for testing only.** Don't collect a real credential with
it: it answers every site without asking, and may keep its keys unencrypted. There is no APK to download,
and it is not part of the NuGet packages.

## What it checks

- The same 17 checks as the [desktop harness](../multipaz/README.md): collecting, proving, refilling and refusing.
- Four more, where the app is killed after it deletes a credential and before it sends the proof. The
  credential must stay gone, and the next one must work.
- Whether the phone can keep ML-DSA keys in its secure hardware. It uses that if it can, and software keys if not.
- How often Android lets the app run in the background, which is when a wallet could refill.

## Build and run

You need Java 21, Gradle 8.14, the Android SDK with platform 37.2 and build tools 35.0.0, and a phone with
Android 8 or later. Turn on USB debugging, connect the phone, and keep it unlocked. Samsung's Auto Blocker stops
USB debugging: turn it back on when you finish.

Set `ANDROID_HOME` to your SDK, and make sure `adb` is on your path or set `ADB` to it. In this folder:

```bash
gradle --no-daemon assembleDebug
```

```bash
adb install -r build/outputs/apk/debug/multipaz-android-debug.apk
```

Then from the repository root:

```bash
dotnet run --project interop/dotnet -- phone interop/multipaz-android/phone-wallet
```

Each run uses new wallets. `phone-wallet forget` deletes them all.

`phone-wallet` takes the same commands as the desktop harness and passes them to the app over the cable. Only
`adb` can send them, not other apps. The app reaches only the servers named in the command, through `adb reverse`,
and trusts only the certificate given with it. `phone-wallet about`
shows the phone's version and what its secure hardware supports.

## Background log

```bash
interop/multipaz-android/phone-wallet background-start
```

```bash
interop/multipaz-android/phone-wallet background-log
```

It asks Android to run it every hour and every day while the phone is online, and records each time, how
Android ranks the app, and whether the phone is online, charging, idle or saving power. It contacts nobody, and the
log stays on the phone until you read it. It also records when the app is opened. The first runs come at once, while
the app is on the screen, so leave out every line where `onScreen` is true. The result depends on the phone, its settings and how often the app is
opened, so don't open it while you measure. `background-stop` ends it.

## Not covered

- iPhones.
- Keys in secure hardware, until someone runs it on a phone that supports ML-DSA there.
- Software keys encrypted with a hardware key. This app keeps them in its private storage, not encrypted.
- Asking the owner, or opening links from a browser. The commands come over the cable.
- Two proofs at once, a power cut or a restart of the phone. The app runs one command at a time and asks SQLite to
  finish writing each change, but no check would notice if it did not.
- Whether each credential's private key is gone too. `SingleUseTest` checks that on desktop Java, with the same code.
- CI does not build it.
