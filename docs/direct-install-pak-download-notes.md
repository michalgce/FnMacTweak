# DirectInstall Pak Download Notes

Context: Fortnite can switch install bundle delivery from `ChunkDBs` to `DirectInstall`.
When this happens, previously downloaded `*.chunkdb` files may not satisfy runtime
validation. The game then looks for final DirectFile assets under
`PersistentDownloadDir/InstalledBundles/<Bundle>/...` and sometimes also checks
`PersistentDownloadDir/ChunkDownload/<Bundle>/...`.

## Symptoms

The runtime log may show:

```text
InstallBundleSourceBPS: [FortniteBROnDemand] Background download type changed!
New InstallBundleSourceBPS:DirectInstall != InstallBundleSourceBPS:ChunkDBs
Uninstalling ... because switch background types 1 to 2
Cleaning up invalid installed content
```

The server kick chain looks like:

```text
ClientWasKicked Reason: You were removed from the match due to errors in your installation.
ReasonKey: KickPlayerPakFileViolation
NMT_CloseReason
```

The file trace will usually show missing DirectInstall files:

```text
PersistentDownloadDir/InstalledBundles/<Bundle>/fortnitegame/content/paks/<pak>.ucas
PersistentDownloadDir/InstalledBundles/<Bundle>/fortnitegame/content/paks/<pak>.utoc
PersistentDownloadDir/InstalledBundles/<Bundle>/fortnitegame/content/paks/<pak>.pak
```

## Source Of Truth

The DirectInstall URL and target path are in `Full.ini`:

```text
/Users/michalwitkowski/Library/Containers/A53AAE18-D882-4EF4-A999-FC135D74A510/Data/Documents/FortniteGame/PersistentDownloadDir/ManifestCache/HG9Txjx4c_AY-e5iUUKhdj190pxigA/Full.ini
```

Each entry has this shape:

```text
DirectFile="Fortnite/MobileContent/<manifest-id>/<file-id>,fortnitegame/content/paks/file.ucas,<install-size>,<download-size>,<hash-hint>"
```

The download URL is:

```text
https://egs-cloudfront-chunks.epicgamescdn.com/<first-field>
```

Example:

```text
DirectFile="Fortnite/MobileContent/6afc28348e1939c1/aa5ee71909287116210477aca90ec421f5a7e43f37663b5b0b09c74c0dc36d80,fortnitegame/content/paks/pakchunk50optional-iosclient.ucas,74030464,74030464,1afff6982f04e92"
```

downloads from:

```text
https://egs-cloudfront-chunks.epicgamescdn.com/Fortnite/MobileContent/6afc28348e1939c1/aa5ee71909287116210477aca90ec421f5a7e43f37663b5b0b09c74c0dc36d80
```

and installs to:

```text
PersistentDownloadDir/InstalledBundles/<Bundle>/fortnitegame/content/paks/pakchunk50optional-iosclient.ucas
```

## Finding Entries

Search the manifest for the missing runtime filename:

```sh
rg -n 'pakchunk50optional-iosclient|pakchunk50ondemand-iosclient|pakchunk50ondemandoptional-iosclient' \
  /Users/michalwitkowski/Library/Containers/A53AAE18-D882-4EF4-A999-FC135D74A510/Data/Documents/FortniteGame/PersistentDownloadDir/ManifestCache/HG9Txjx4c_AY-e5iUUKhdj190pxigA/Full.ini
```

Search the runtime trace for missing DirectInstall paths:

```sh
rg 'file event=stat result=-1 errno=2 path=".*(GFP_BRRootOptional|FortniteBROnDemand|FortniteBROnDemandOptional|FortniteBROptional).*\\.(pak|utoc|ucas|txt)"' \
  /Users/michalwitkowski/Library/Containers/A53AAE18-D882-4EF4-A999-FC135D74A510/Data/Documents/FnMacTweak-server-join.log
```

## Safe Download Pattern

Use a staging directory, validate the downloaded byte size, then copy only if the
final file does not already exist. Do not delete bundle directories and do not
overwrite existing files while diagnosing.

```sh
BASE_URL="https://egs-cloudfront-chunks.epicgamescdn.com"
ROOT="/Users/michalwitkowski/Library/Containers/A53AAE18-D882-4EF4-A999-FC135D74A510/Data/Documents/FortniteGame/PersistentDownloadDir/InstalledBundles"
TMP="/private/tmp/fn-directinstall-minimal"

bundle="GFP_BRRootOptional"
rel="fortnitegame/content/paks/pakchunk50optional-iosclient.ucas"
remote="Fortnite/MobileContent/6afc28348e1939c1/aa5ee71909287116210477aca90ec421f5a7e43f37663b5b0b09c74c0dc36d80"
size="74030464"

out="$TMP/$bundle/$rel"
final="$ROOT/$bundle/$rel"
mkdir -p "$(dirname "$out")" "$(dirname "$final")"

if [ -e "$final" ]; then
  existing="$(stat -f %z "$final")"
  if [ "$existing" = "$size" ]; then
    echo "already installed: $final"
    exit 0
  fi
  echo "refusing to overwrite mismatched file: $final ($existing != $size)" >&2
  exit 2
fi

curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$out" "$BASE_URL/$remote"
got="$(stat -f %z "$out")"
if [ "$got" != "$size" ]; then
  echo "size mismatch: got $got expected $size" >&2
  exit 3
fi

cp -n "$out" "$final"
```

## Verification

Use the local verifier after installing files:

```sh
python3 tools/verify_install_bundle.py --bundle GFP_BRRootOptional
python3 tools/verify_install_bundle.py --bundle FortniteBROnDemand
python3 tools/verify_install_bundle.py --bundle FortniteBROnDemandOptional
```

Expected result for a fully satisfied bundle is `installed_ok` with no `missing`
entries. Partial installs are still useful when the runtime trace only asked for
a small subset, but a later server validation may advance to the next missing
pakchunk.

## Minimal Set Downloaded On 2026-05-29

These were downloaded directly from `egs-cloudfront-chunks.epicgamescdn.com` and
placed under `InstalledBundles` without deleting or overwriting existing files:

```text
GFP_BRRootOptional:
  fortnitegame/content/paks/pakchunk50optional-iosclient.pak
  fortnitegame/content/paks/pakchunk50optional-iosclient.utoc
  fortnitegame/content/defaulttags/tagplaceholder_gfp_brrootoptional.txt
  fortnitegame/content/paks/pakchunk50optional-iosclient.ucas

FortniteBROnDemand:
  fortnitegame/content/paks/pakchunk50ondemand-iosclient.pak
  fortnitegame/content/paks/pakchunk50ondemand-iosclient.utoc
  fortnitegame/content/paks/pakchunk50ondemand-iosclient.ucas

FortniteBROnDemandOptional:
  fortnitegame/content/paks/pakchunk50ondemandoptional-iosclient.pak
  fortnitegame/content/paks/pakchunk50ondemandoptional-iosclient.utoc
  fortnitegame/content/paks/pakchunk50ondemandoptional-iosclient.ucas
```

After that:

```text
GFP_BRRootOptional: installed_ok 4/4
FortniteBROnDemand: installed_ok 3, remaining full-bundle missing entries still exist
FortniteBROnDemandOptional: installed_ok 3, remaining full-bundle missing entries still exist
```
