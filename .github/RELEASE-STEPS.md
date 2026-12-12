# What to do after cutting a release

The workflow builds the APK and publishes it as a release asset. One step
happens after that, by hand, and it is easy to forget.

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
