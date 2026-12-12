# What to do after cutting a release

The workflow builds the APK and publishes it as a release asset. One step
happens after that, by hand, and it is easy to forget.

## The signing key was rotated on 12 December 2026

Before that date the release keystore was `toolbox-release.jks`, sitting in this
repository together with its passwords in `app/build.gradle`. This repository is
public, so anyone could read that key and sign an APK that Android would accept
as a genuine Tool Box update. The key was rotated for that reason.

The retired key was not simply thrown away. The APK is now signed with both keys
and carries a rotation lineage, so Android can move the app from the old key to
the new one without anyone losing their data:

- Android 13 and newer (API 33+) reads the v3.1 block, sees the new key, follows
  the lineage back to the retired key, and accepts the update in place.
- Android 12 and older (API 24-32) reads the v2 and v3 blocks, which are signed
  with the retired key, and accepts the update in place too.
- Nobody has to uninstall anything.

That last point has a price worth knowing: the retired key still signs the APK
for Android 12 and older, because those versions have no way to verify a
lineage. So anyone holding the retired key can still produce an APK that a phone
on Android 12 or older would accept as an update. Android 13 and newer is
protected by the lineage. Removing the retired key from the APK completely is
possible, but it means every phone on Android 12 and older has to uninstall and
reinstall once. That is the trade to make, not a mistake to fix.

| | |
| --- | --- |
| Retired key, signs for API 24-32 | `86e439d5bf462950df6c8c9d8a013ab5436533ee62e4433f80cc7d94fa7b81db` |
| New key, signs for API 33+ | `d6b56bb9ae6d66fb6b65b89f0109860a080cdbf695abc8e2013f91c6d962f689` |

The new key is RSA 4096, alias `toolbox-release`, valid until 4 December 2056.
The retired key is RSA 2048, alias `toolbox`.

The retired keystore is still in this repository's git history. Nothing in the
current tree is: no keystore, no password, no base64 blob.

## Where the two keys live

1. The vault, as three entries:
   - `Tool Box release keystore password`: username `toolbox-release` and the
     new keystore password, which is also the new key password.
   - `Tool Box release keystore file (base64 PKCS12)`: the new keystore file as
     one line of base64. `base64 -d` on that line gives the `.jks` back.
   - `Tool Box retired keystore file (base64 PKCS12)`: the same for the retired
     key, which is needed on every build for Android 12 and older. It is not a
     secret in the usual sense, because it was public for months, but it is
     kept out of the tree all the same. Its password is in
     `Tool Box retired keystore password`, username `toolbox`.
2. The repository secrets of `v11077577-lab/Tool-Box`:

   | Secret | What it holds |
   | --- | --- |
   | `TOOLBOX_KEYSTORE_BASE64` | the new keystore file, base64, one line |
   | `TOOLBOX_STORE_PASSWORD` | the new keystore password |
   | `TOOLBOX_KEY_ALIAS` | `toolbox-release` |
   | `TOOLBOX_KEY_PASSWORD` | the new key password |
   | `TOOLBOX_OLD_KEYSTORE_BASE64` | the retired keystore file, base64, one line |
   | `TOOLBOX_OLD_STORE_PASSWORD` | the retired keystore password |
   | `TOOLBOX_OLD_KEY_ALIAS` | `toolbox` |
   | `TOOLBOX_OLD_KEY_PASSWORD` | the retired key password |

The workflow writes both keystores out to the runner's temporary folder and
passes the eight values to the signing steps as environment variables.
`app/build.gradle` reads only the new key's four variables and never a file in
the repository. If a secret is missing, the workflow stops before building and
says so.

## The lineage file

`toolbox-lineage.bin` at the root of the project is the proof of rotation. It is
public data: it holds both certificates and the signatures that chain them, and
a copy of it sits inside every APK that ships. It is not a secret and it must
not be regenerated, because a new lineage would break the chain that installed
apps are checking. Its sha256 is
`bc04de85caaa1a28ab13b89c915394aab963e9b921dfab1fd1df74b7c0ae7553`.

`apksigner lineage --in toolbox-lineage.bin --print-certs` prints its two
certificates, retired key first.

## Copy the new APK onto the website

The Tool Box button on https://vishaltechnologyforblind.github.io/ does not
point at GitHub. It points at a copy of the APK that sits in the website repo,
so a phone saves the file from the same address as the page and no redirect or
third-party host is involved. That copy does not update itself.

After the release is published:

1. Download the new `Tool-Box.apk` from the release, the same asset the release
   page offers.
2. In the repo `Vishaltechnologyforblind/vishaltechnologyforblind.github.io`,
   branch `main`, replace the file `Tool-Box.apk` at the root with it. Keep the
   name exactly `Tool-Box.apk`.
3. Check the file before committing: its sha256 must match the digest GitHub
   shows for the release asset.
4. Commit and push, then wait for the Pages build of that commit to finish.
5. Fetch https://vishaltechnologyforblind.github.io/Tool-Box.apk and check the
   sha256 of what comes back is the same again. That is the proof the button
   serves the new build.

Until this is done the button keeps handing out the previous version, with no
warning to anyone.

## Building his own copy

The public build is the workflow above. His own build is made from the same
source with the AI keys and the private flag, then signed the same way:

```
export TOOLBOX_KEYSTORE_PATH=/path/to/toolbox-release.jks
export TOOLBOX_STORE_PASSWORD=...      # from the vault
export TOOLBOX_KEY_ALIAS=toolbox-release
export TOOLBOX_KEY_PASSWORD=...        # from the vault
export TOOLBOX_ELEVENLABS_KEY=...      # from the vault
export TOOLBOX_GROK_KEY=...            # from the vault
./gradlew assembleRelease -Ptoolbox.public=false

apksigner sign \
  --ks /path/to/toolbox-retired.jks --ks-key-alias toolbox \
  --ks-pass env:TOOLBOX_OLD_STORE_PASSWORD --key-pass env:TOOLBOX_OLD_KEY_PASSWORD \
  --next-signer \
  --ks "$TOOLBOX_KEYSTORE_PATH" --ks-key-alias toolbox-release \
  --ks-pass env:TOOLBOX_STORE_PASSWORD --key-pass env:TOOLBOX_KEY_PASSWORD \
  --lineage toolbox-lineage.bin --rotation-min-sdk-version 33 \
  --v1-signing-enabled false \
  --in app/build/outputs/apk/release/app-release.apk --out Tool-Box.apk
```

Leave the two AI keys out for anything that goes on the website: the public
build carries no credentials, and `PUBLIC_APP` compiles the diagnostics out.

## Sizes

The website repo takes the APK as a plain file, and GitHub refuses any file
over 100 MiB, so the Tool Box APK at about 24 MB is fine but Hidden TTS at
about 116 MB cannot be served this way. Each release also adds the APK's full
size to that repo's history, which is the cost of this arrangement.

## Also worth knowing

- The site is published from `Vishaltechnologyforblind/vishaltechnologyforblind.github.io`,
  file `index.html`. `v11077577-lab/v11077577-lab.github.io` is an old copy
  that is still live and should not be used.
- The Netlify server (`tool-box-ybad.netlify.app`) deploys from this repository,
  from `netlify.toml` and `netlify/functions/`. The workflow ignores those
  paths, so pushing them never cuts an APK release.
- `ToolBox-source.zip` is the project as it is uploaded from a phone, and it
  carries its own copy of this workflow. Keep the two copies of
  `.github/workflows/build.yml` the same.
