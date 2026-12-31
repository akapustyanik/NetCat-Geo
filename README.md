# NetCat Geo

Daily non-commercial routing data. See [sources, attribution and licensing](NOTICE.md) and [license texts](licenses/). The build and signing scripts are provided under [GPL-3.0](licenses/GPL-3.0.txt).

The [workflow](.github/workflows/release.yml) runs at 01:37 UTC or on manual dispatch. The producer runs separately from signing. To reproduce the unsigned files on Ubuntu 24.04 x86-64 with Python 3.12 and curl, run `python3 producer/build.py --out dist`. Inputs may change during the day. Check metadata.json for versions and digests. A failed build leaves the last published release available.

## Consumers

1. Pin [the P-256 public key](public-key.txt) in the consumer through a trusted channel. Download [manifest.json](https://github.com/akapustyanik/NetCat-Geo/releases/latest/download/manifest.json) via HTTPS. Decode payload and signature using standard Base64. Verify ECDSA SHA-256 over the decoded payload bytes. The signature contains two 32-byte unsigned big-endian integers in IEEE P1363 format.
2. Require schema 1, an unexpired expiresUtc, and a newer UTC version (YYYYMMDDhhmmss). Reject conflicting digests for a known version. Fetch files under `https://github.com/akapustyanik/NetCat-Geo/releases/download/ru-<version>/<filename>`. Verify byte lengths and SHA-256 using the signed files map. The root size and sha256 refer to ru.json.
3. Validate contents and activate one complete generation. Keep the last working version if a check fails. Never install a lower version over a newer one. A corrected release receives a fresh version.

## Files

* NetCat uses only ru.json (sing-box v3). Russian names and the merged Russian and VK address sets match independently. Preserve exact names and inclusive suffixes. Treat TXT service groups as overlapping subsets.
* Russian-only alternatives are ru.srs, netcat-ru.dat and netcat-ip.dat. The DAT category is NETCAT-RU.
* ads and malware have their own JSON and SRS exports. Combined block.json, block.srs and netcat.dat (NETCAT) are exclusively for server BLOCK policies. Server-specific rules and credentials stay outside this repository.
