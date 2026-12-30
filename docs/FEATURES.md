# Features

Every login is described by eight features. The risk step derives them from the request, the GeoLite2 databases and the optional RTT measurement ([ARCHITECTURE.md](ARCHITECTURE.md#32-login-path)). This page describes where each value comes from, how it is normalised and when the sentinel value is assigned. Which engine uses which feature is described in [ENGINES.md](ENGINES.md).

## Feature catalogue

| Key | Source | History column | Value in the statistics | Max. length |
|---|---|---|---|---|
| `ip_address` | client address as resolved by Keycloak, normalised | `IP_ADDRESS` | the address | 45 |
| `ip_asn` | GeoLite2 ASN | `IP_ASN` | the AS number | 32 |
| `ip_country` | GeoLite2 Country | `IP_COUNTRY` | the ISO code | 64 |
| `ua_string` | `User-Agent` header | `UA_STRING` (text), `UA_STRING_H` (SHA-256) | the SHA-256 | 512 (text), 64 (hash) |
| `ua_browser` | parsed User-Agent | `UA_BROWSER` | the value | 64 |
| `ua_os` | parsed User-Agent | `UA_OS` | the value | 64 |
| `ua_device_type` | derived from the parsed User-Agent | `UA_DEVICE_TYPE` | the value | 32 |
| `rtt_bucket` | RTT measurement, optional | `RTT_BUCKET`, raw value in `RTT_RAW` | the bucket | 32 |

The catalogue is fixed. Features cannot be switched off individually, because the schema, the statistics, the EXTEND weights and the FNN inputs depend on it. Every login carries all eight values. A value that is missing or cannot be resolved is stored as the sentinel ([below](#the-sentinel-__unresolved__)). `RTT_RAW` holds the measured milliseconds. It is stored but is neither a feature nor part of the statistics.

Input is limited at the system boundary. The User-Agent is cut to 512 characters before it is parsed. Before a history row is written, every value is checked against its column width. A value that is too long is stored as the sentinel, and a WARN `… exceeds its declared length …, storing sentinel.` is logged.

## IP address

The IP address is the client address as Keycloak resolves it. Behind a reverse proxy it therefore depends on Keycloak's proxy configuration. The extension never reads `X-Forwarded-For` or similar headers itself. Three settings decide whether the address, and with it country and ASN, can be trusted:

- `--proxy-headers` must be set. Without it, all logins share the proxy's address, and the three features carry no signal.
- Keycloak must be reachable only through the proxy, with the accepted senders restricted by `--proxy-trusted-addresses`.
- The first proxy must overwrite `X-Forwarded-For`, not append to it. `$proxy_add_x_forwarded_for` keeps a value the client sent, and the client can then choose its address.

The address is normalised before use. Surrounding whitespace, an IPv6 zone such as `%eth0` and brackets are removed. Only literal addresses are accepted: IPv4 as four decimal octets, or IPv6. A host name is never accepted, so no DNS lookup takes place. The address is stored in Java's canonical text form (`InetAddress.getHostAddress`). Anything else is assigned the sentinel value. The same normalised value is used for the GeoIP lookup, the RTT IP binding and the history.

Failure rows store the client address as Keycloak reports it, without this normalisation ([DATA-MODEL.md](DATA-MODEL.md)).

## Country and ASN

Country and ASN are looked up in the GeoLite2 Country and GeoLite2 ASN databases. Both are local `.mmdb` files held in memory. The country is stored as its ISO 3166-1 alpha-2 code, for example `DE`. The ASN is stored as the bare number without the `AS` prefix, for example `3320`.

A lookup yields the sentinel when the IP address is the sentinel, when the address is not in the database (private ranges, new allocations) or when the record has no code or number. A missing database, even only one of the two, and an I/O error during a lookup are systemic failures. The login is then not scored ([ARCHITECTURE.md](ARCHITECTURE.md#51-failure-handling)). How the files are obtained and reloaded is described in the README section [GeoIP Databases](../README.md#geoip-databases).

## User-Agent

The extension reads the first `User-Agent` header and trims it. A missing or empty header becomes the sentinel. A header longer than 512 characters is cut to 512, and a DEBUG line is logged. The header is parsed with uap-java (ua-parser with the uap-core rules), which is bundled in the JAR.

| Feature | Value | Example |
|---|---|---|
| `ua_string` | the header text. Compared and counted as its SHA-256 hex digest, so the statistics key has a fixed width | — |
| `ua_browser` | family, major and minor version, joined with dots | `Chrome.120.0` |
| `ua_os` | family and major version | `Windows.10` |
| `ua_device_type` | `Bot`, `Desktop`, `Mobile` or `Tablet`, see below | `Desktop` |

The SHA-256 digest is unsalted and is not a pseudonymisation. For `ua_browser` and `ua_os`, the value stops at the first missing part. The family `Other` becomes the sentinel. A value longer than 64 characters is reduced to the family alone, and if that is still too long, it becomes the sentinel.

`ua_device_type` takes the first rule that matches:
1. `Bot` if the parser reports a spider
2. `Tablet` for iOS on an iPad
3. `Mobile` for any other iOS device
4. `Mobile` for Android with `Mobile` in the header
5. `Tablet` for any other Android device
6. `Desktop` if the parser reports a desktop device, or the OS is Windows, Mac OS X, Linux, Ubuntu or Chrome OS
7. otherwise the sentinel

If the parser fails on a single header, browser, OS and device type become the sentinel and the login is scored as usual. If the parser cannot be built at startup, Keycloak does not start ([ARCHITECTURE.md](ARCHITECTURE.md#31-startup)).

The User-Agent is set by the client, and an attacker can copy a victim's header. It adds information only in combination with the network features.

## Round-trip time

The round-trip time (RTT) is optional and off by default (`rtt-enabled`). [ARCHITECTURE.md](ARCHITECTURE.md#34-rtt-measurement) describes the measurement, and the README section [Round-trip time](../README.md#round-trip-time-optional) describes its costs and limits. The value is the lowest sample over the measurement rounds, in whole milliseconds, taken with the server clock.

The value is stored as a bucket, as raw milliseconds will hardly be identical and would often count as unseen. The buckets double from 25 ms:

| Measured | Bucket |
|---|---|
| 1 to 24 ms | `0` |
| 25 to 49 ms | `25` |
| 50 to 99 ms | `50` |
| 100 to 199 ms | `100` |
| 200 to 399 ms | `200` |
| 400 to 799 ms | `400` |
| 800 to 2000 ms | `800` |

A measurement that cannot be used becomes the sentinel. The reason appears in the DEBUG line `RBA RTT: measurement unresolved …`:

| Reason | Meaning |
|---|---|
| `MISSING_FIELD` | the form contains no nonce: JavaScript blocked, the script failed or the chain did not finish |
| `INVALID_NONCE` | the nonce is not 43 characters of Base64url |
| `UNKNOWN_NONCE` | the nonce is unknown, already used or older than 120 s |
| `IP_MISMATCH` | the chain ran from a different address than the login |
| `INCOMPLETE_ROUNDS` | fewer than 3 rounds |
| `IMPLAUSIBLE` | no sample, or a value above 2000 ms |
| `STORE_UNAVAILABLE` | the single-use store failed. This is also a systemic failure, and the login is escalated |

With EXTEND, a missing measurement raises the score systematically ([ENGINES.md](ENGINES.md#extend)).

## The sentinel `__unresolved__`

The sentinel is one value for every feature and every reason. It is also the column default of the history table. Engines treat it as never seen: its count is 0 on both sides, and SIMPLE never matches it. The rebuild leaves it out of all statistics and observation counts. A pair of related features, such as IP address and ASN, is not counted when one of the two is the sentinel. The other pairs of the same login still count.

A sentinel affects only the value it replaces. The login is scored as usual. This differs from a systemic failure, where no score is computed ([ARCHITECTURE.md](ARCHITECTURE.md#51-failure-handling)).
