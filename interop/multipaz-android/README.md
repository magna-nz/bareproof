# Multipaz on an Android phone

A small app that runs the published [Multipaz](https://github.com/openwallet-foundation/multipaz) 0.103.0 on a
real phone, against our own issuer and sites. **It is for testing only.** Don't collect a real credential with
it: any app on the phone can start it, and it answers every site without asking. There is no APK to download,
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

Run `phone-wallet forget` before you run the checks again. It deletes the test wallets.

`phone-wallet` takes the same commands as the desktop harness and passes them to the app over the cable. The
app reaches only the test servers, through `adb reverse`, and trusts only their certificate. `phone-wallet about`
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
log stays on the phone until you read it. The result depends on the phone, its settings and how often the app is
opened, so don't open it while you measure. `background-stop` ends it.

## Not covered

- iPhones.
- Keys in secure hardware, until someone runs it on a phone that supports ML-DSA there.
- Software keys encrypted with a hardware key. This app keeps them in its private storage, not encrypted.
- Asking the owner, or opening links from a browser. The commands come over the cable.
- CI does not build it.
