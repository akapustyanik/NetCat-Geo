## Routing data and sources

Use **ru.json** for Russian DIRECT rules. A domain OR an IP match is sufficient. The other exports include separate ad and malware lists. The combined block rules are for server rejection only. Never route with block.srs, block.json or netcat.dat as DIRECT.

This non-commercial project filters, combines, deduplicates and re-encodes data. Source versions and hashes are recorded in metadata.json. The source code and license texts are in [NetCat-Geo](https://github.com/akapustyanik/NetCat-Geo). Each component retains its applicable terms.

* [Loyalsoldier](https://github.com/Loyalsoldier/v2ray-rules-dat) and [HaGeZi](https://github.com/hagezi/dns-blocklists) publish under GPL-3.0. Underlying data licenses also apply.
* [v2fly GeoIP](https://github.com/v2fly/geoip) data under CC BY-SA 4.0 retains that license where applicable. [v2fly domain-list-community](https://github.com/v2fly/domain-list-community), [w1zardz](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling) and [kyoresuas](https://github.com/kyoresuas/ru-direct) use MIT.
* VK network announcements and holder checks use [RIPEstat](https://stat.ripe.net/), RIPE NCC. See [conditions](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/). Contact RIPE NCC before commercial use. No affiliation or endorsement is implied.

Verify manifest.json with the pinned public key before using any data. Keep the previous verified release on failure.
