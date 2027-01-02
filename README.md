[![Release](https://img.shields.io/github/v/release/Lankyie/Risk-Based-Authentication-for-Keycloak)](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/releases/latest)
[![CI](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/actions/workflows/ciTesting.yaml/badge.svg)](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/actions/workflows/ciTesting.yaml)
[![License](https://img.shields.io/github/license/Lankyie/Risk-Based-Authentication-for-Keycloak)](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/blob/main/LICENSE)

# Table of Contents
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Help and Community](#help-and-community)
- [Installation](#installation)
  - [Compatibility](#compatibility)
    - [Keycloak 26.2 and older](#keycloak-262-and-older)
  - [GeoIP Databases](#geoip-databases)
  - [Activation Checklist](#activation-checklist)
  - [Authentication Flow Layout](#authentication-flow-layout)
  - [Reverse proxy and client IP](#reverse-proxy-and-client-ip)
- [Operation](#operation)
  - [Choosing an engine](#choosing-an-engine)
    - [Limits of the bundled FNN model](#limits-of-the-bundled-fnn-model)
  - [New users (TOFU)](#new-users-tofu)
  - [Round-trip time (optional)](#round-trip-time-optional)
  - [Logging and events](#logging-and-events)
  - [Behaviour on failure](#behaviour-on-failure)
  - [Upgrading](#upgrading)
    - [From 0.1.0 to 0.2.0](#from-010-to-020)
    - [Keycloak upgrades and removal](#keycloak-upgrades-and-removal)
- [Configuration](#configuration)
  - [Risk step settings](#risk-step-settings)
  - [Authenticator scope](#authenticator-scope)
  - [Statistics and retention](#statistics-and-retention)
- [Data protection and retention](#data-protection-and-retention)
- [Development](#development)
  - [Setup script for test realms](#setup-script-for-test-realms)
- [Citation and acknowledgements](#citation-and-acknowledgements)
- [License](#license)

# Risk Based Authentication for Keycloak
RBA enables dynamic MFA: every login attempt gets a risk score, and a high score triggers an MFA challenge. This strengthens password logins while asking for a second factor far less often than always-on MFA [1]. Large online services use RBA [2].

The risk score is calculated through a statistical model. This extension offers three risk engines. SIMPLE scores the share of the login's feature values that this user has never used before. EXTEND, the default, combines how common each value is for this user with how common it is across all users of the realm. FNN is a feed-forward neural network that takes the EXTEND likelihoods as input [4]. SIMPLE and EXTEND follow Wiefling et al. [1], based on Freeman et al. [3].

Features are derived from the client IP (the address, its country and its ASN), the User-Agent (the string, browser, OS and device type) and, optionally, the round-trip time (off by default). A configurable MFA threshold defines when a second factor is requested. New users pass a trust-on-first-use phase until they have 12 recorded logins (configurable). In this phase the extension requires a second factor (default), lets the login through unscored while the history builds up, or scores with SIMPLE and separate thresholds. A user's very first login always requires a second factor.

**Password verification is out of scope.** The extension does not replace, change or bypass Keycloak's password check. Keycloak's own *Username Password Form* checks the credentials exactly as before. The risk step runs only after that check has succeeded, and then decides one thing: whether the login is allowed, needs a second factor, or is denied (configurable, off by default).

## How it works

![How it works: Keycloak checks the password, the RBA extension extracts the features and decides by TOFU mode or engine with history and statistics, Keycloak continues with ALLOW, MFA or REJECT](docs/images/how-it-works.drawio.svg)

The risk step runs after the password form. It extracts the features from the request and resolves country and ASN from local GeoIP files. Users with fewer than `tofu-threshold` recorded logins are handled by the [TOFU mode](#new-users-tofu), all others are scored by the configured engine against their own history and the realm statistics. The score decides between `ALLOW`, `MFA` (the conditional OTP sub-flow) and `REJECT` (only when activated). After a successful login the event listener `rba-history-writer` stores the features as a history row, and a scheduled job rebuilds the realm statistics from the history.

| Feature | Derived from | Optional |
|---|---|---|
| IP address | Client address as resolved by Keycloak ([Reverse proxy](#reverse-proxy-and-client-ip)) | no |
| Country, ASN | GeoLite2 Country and ASN | no |
| User-Agent string | `User-Agent` header, cut to 512 characters | no |
| Browser, OS, device type | Parsed User-Agent | no |
| Round-trip time | Measured by a script on the login page | yes, `rtt-enabled` |

For information about the features, their normalization, persistence, and more, see [FEATURES.md](docs/FEATURES.md).
For information about the engines, loading, their integration, and more, see [ENGINES.md](docs/ENGINES.md).
For the extension architecture, see [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start
1. Put `risk-based-authentication-<version>.jar` from the [latest release](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/releases/latest) into `providers/` and the two [GeoIP databases](#geoip-databases) into `/opt/keycloak/data/geoip/`. The extension creates its tables in Keycloak's database at startup.
2. Set up the realm with the [Activation Checklist](#activation-checklist). For a test realm in the local Docker stack, a [script](#setup-script-for-test-realms) does most of it.
3. Log in. The first login always requires a second factor, because there is no history to score yet. Afterwards the table `rba_login_history` holds one row.

No setting is required. By default the extension uses EXTEND, asks for a second factor from a score of 0.5 and never denies ([Configuration](#configuration)).

## Help and Community
Report bugs and questions as [GitHub Issues](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/issues). Report security problems only as described in [SECURITY.md](SECURITY.md).

Known issues:
- **The `LOGIN` event carries no `rba-*` details if another page follows the password form**, such as the OTP page or a required action. The decision, the second factor and the history row are not affected, and the server log has the decision ([Logging and events](#logging-and-events)).
- **Only the browser flow is supported.** Other flows, such as direct grant, and sessions continued through SSO are not scored.

# Installation
## Compatibility
| Component | Tested |
|---|---|
| Keycloak | **26.8.4** (main version), 26.7.5, 26.6.4, 26.5.7, 26.4.7, 26.3.5 |
| Keycloak, with [a different setup](#keycloak-262-and-older) | 26.2.5, 26.1.4, 26.0.8, 25.0.6 |
| Java | 21, which is also the minimum |
| Database | PostgreSQL 16. Others are [untested](docs/DATA-MODEL.md#supported-databases) |

The Keycloak versions were tested by hand in the official container image, the [risk step settings](#risk-step-settings) on 26.8.4 only. CI builds and tests every commit against 26.3.5 and 26.8.4, with the persistence tests on H2. Anything not listed is untested, not unsupported.

### Keycloak 26.2 and older
- Write the options in this README with single hyphens, for example `--spi-authenticator-rba-authenticator-rtt-enabled=`. The format with `--` is ignored without a message, and the extension runs with its defaults.
- In a copy of the `browser` flow, the conditional sub-flow is called `Browser - Conditional OTP`, and `OTP Form` is already **Required**.

## GeoIP Databases
The extension reads `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` as local files. Download them with a free MaxMind account, for example with `geoipupdate` on a schedule, and mount them at `/opt/keycloak/data/geoip/`, or set `country-db-path` and `asn-db-path`.

New or changed files are loaded within `geoip-reload-interval-minutes` (default 15), without a restart. While a file is missing, no login is scored and every login is escalated: second factor where one is configured, denial otherwise.

> [!IMPORTANT]
> The GeoLite licence requires you to replace old copies within 30 days of an update, and it does not allow passing the files on, for example in a published image.

This product includes GeoLite data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com). The databases are not distributed with this extension.

## Activation Checklist
Each step fails silently when missed.

| # | Step | How to verify | If missed |
|---|---|---|---|
| 1 | [GeoIP databases](#geoip-databases) mounted | Startup log: `RBA GeoIpService successfully initialized.` | Every login escalated: second factor or denial |
| 2 | Event listener `rba-history-writer` added to the realm | One new row in `rba_login_history` per login with credentials, none for SSO | No history, scoring has no data. Logged once per realm and node: `RBA History writer listener 'rba-history-writer' is not configured for realm …` |
| 3 | `Risk-based Authentication` as **Required** after the password form, in a bound copy of the `browser` flow ([layout](#authentication-flow-layout)) | As step 2 | No scoring. At the top level of the flow, the step makes every login fail, and the log shows `REQUIRED and ALTERNATIVE elements at same level!` |
| 4 | In the conditional sub-flow after it: `Condition - user configured` replaced by `Condition - RBA requires MFA`, **Required** | Decision `MFA` shows the OTP prompt | Without the new condition, `MFA` behaves like `ALLOW`. With both conditions, it does so for users without OTP |
| 5 | In the same sub-flow: `OTP Form` changed from **Alternative** to **Required** | A user without OTP gets the OTP setup | Users without OTP get HTTP 400, and the log shows `KC-SERVICES0013: Failed authentication` |
| 6 | Required action **Configure OTP** enabled | As step 5 | Users without OTP fail at the OTP step, in a new realm all of them |

At startup, the line `RBA initialized: …` shows the version and the server-wide options. The first login through the risk step logs its settings as `RBA step effective: …`. Six WARN lines `KC-SERVICES0047: … is implementing the internal SPI …` are expected. After the first rebuild, `rba_stat_global` holds a row for the realm.

## Authentication Flow Layout
```text
Level 0   Cookie                            ALTERNATIVE
Level 0   <forms sub-flow>                  ALTERNATIVE
Level 1     RBA RTT Prepare                 REQUIRED      (RTT only)
Level 1     Username Password Form          REQUIRED
Level 1     Risk-based Authentication       REQUIRED
Level 1     <conditional OTP sub-flow>      CONDITIONAL
Level 2       Condition - RBA requires MFA  REQUIRED
Level 2       OTP Form                      REQUIRED
```

## Reverse proxy and client IP
The IP, country and ASN features use the client address as Keycloak resolves it. If Keycloak's proxy settings are wrong, all logins share the proxy's address and the features carry no signal, or a client can forge them ([details](docs/FEATURES.md#ip-address)). To check, compare `ip_address` in `rba_login_history` with your real address.

# Operation
## Choosing an engine
Set with **Risk model** in the [risk step settings](#risk-step-settings). The engine scores users past the [TOFU phase](#new-users-tofu).

| | SIMPLE | EXTEND (default) | FNN |
|---|---|---|---|
| Uses | IP address and User-Agent string, seen before by this user or not | All features, weighted | Likelihoods of seven features, combined by a neural network |
| Score | 0, 0.5 or 1 | 0 to 1 | 0 to 1 |
| Needs | The user's history | User history and realm statistics | User history and realm statistics, at least about 500 users |
| Uses RTT | no | yes, with `rtt-enabled=true` | no |
| Choose when | A decision that can be explained per login matters more than resolution | General use | Not in production, see below |

Switching the engine changes the score distribution. Re-tune the thresholds afterwards.

### Limits of the bundled FNN model

> [!WARNING]
> **Select the risk model `FNN` in production at your own risk.** The bundled weights `fnn-rba-rotter-2025` come from Rotter et al. [4] and were trained on a specific population. In the authors' words they are optimised for a fixed dataset and are not proven to be safe for use on every dataset.

| Limit | What to do |
|---|---|
| **The weights are fitted to another population.** A different distribution of feature values shifts the operating point, not only the score. | Treat the thresholds as uncalibrated. Compare the score distribution against EXTEND on the same traffic, in a staging realm with realm-scale statistics. |
| **There is a realm-size floor.** Below about 500 users the score collapses for every login, regardless of risk ([measured values](docs/ENGINES.md#limits-of-the-bundled-model)). A realm with few recorded logins has the same effect. | Do not enable FNN in a small or new realm. No threshold compensates for this. |
| **Transferability has not been demonstrated**, and cannot be measured in production. Recalibration needs labelled attacks, which production traffic does not have. | Use EXTEND. A model fitted to your population needs labelled data and new training. |
| **The model is public and not monotone.** Some suspicious combinations can score lower than less suspicious ones, and an attacker can search for them offline. | Do not treat a low FNN score as stronger evidence than a low EXTEND score. Where that matters, use EXTEND. |

## New users (TOFU)
A user counts as new while they have fewer than `tofu-threshold` (default 12) recorded logins in the statistics window, counted at the last statistics rebuild. The TOFU settings belong to the [risk step](#risk-step-settings).

| Recorded logins | Behaviour |
|---|---|
| 0 | Always `MFA`, not scored, whatever `tofu-mode` says. A user without a second factor is taken through OTP enrolment |
| 1 to `tofu-threshold` − 1 | `tofu-mode` decides: `REQUIRE_MFA` (default) asks for a second factor on every login, `LOG_AND_ALLOW` allows without scoring, `SIMPLE` scores with SIMPLE against `tofu-risk-threshold-mfa` and never denies |
| `tofu-threshold` or more | `rba-model` scores |

Completed logins are recorded in every mode. TOFU cannot be switched off. `tofu-threshold=1` is the minimum and leaves the second factor for the login without history.

What it costs:

- **The first enrolment is trust on first use.** Whoever first logs in with a valid password enrols the second factor.
- **With `LOG_AND_ALLOW`, an attacker with the password gets in during this phase**, and their logins become part of the user's history.
- **Installing into an existing realm starts an enrolment wave.** Every user without a second factor enrols at their next login.
- **New logins are invisible until the next rebuild.** A shorter `rebuild-interval-minutes` narrows this.
- **A user absent longer than `lookback-days` counts as new again.**

## Round-trip time (optional)
A script on the login page sends a chain of requests to `/realms/{realm}/rba-rtt/`. The server measures the intervals, and EXTEND uses the result as a feature ([measurement](docs/ARCHITECTURE.md#34-rtt-measurement)). To enable it:

1. Set `rtt-enabled=true`.
2. Add `RBA RTT Prepare` directly before the password form ([layout](#authentication-flow-layout)).
3. Use the login theme `rba-rtt`, or add `scripts=js/rba-rtt.js` to your own login theme.

The login page, also after a wrong password, must load `js/rba-rtt.js`. If a step is missing, every login gets the RTT sentinel and a higher score. The log line `RBA RTT: measurement unresolved …` (`DEBUG`) names the [reason](docs/FEATURES.md#round-trip-time).

What it costs:

- **It can be imitated.** A client can lengthen the measurement but not shorten it. An attacker with a host close to the victim's usual network produces a matching value.
- **Behind a CDN it measures the distance to the edge node**, not to Keycloak. Leave it off there.
- **It moves the score scale.** Re-tune the thresholds after switching.
- **Users who block JavaScript score consistently higher.**
- **The endpoint is public.** Its built-in rate limit does not hold against an attacker who rotates through many networks. Add a second limit for `/realms/*/rba-rtt/` at your reverse proxy.

If you do not use the measurement, `--spi-realm-restapi-extension--rba-rtt--enabled=false` (build-time option) removes the endpoint.

## Logging and events
Decisions are logged as `RBA decision: …`, at `INFO` for `MFA` and `REJECT` and at `DEBUG` for `ALLOW`. If a risk source is unavailable or a setting of the risk step is invalid, there is only the `ERROR` line with the cause. The risk step also writes `rba-*` details into the Keycloak event of its request, stored when **Save events** is on. [ARCHITECTURE.md](docs/ARCHITECTURE.md#56-observability) lists the details, an example query and the log lines during an outage.

- **Denials** are `LOGIN_ERROR` events with the error `rba_rejected` (score at or above the reject threshold), `rba_source_unavailable` or `rba_config_invalid` ([Behaviour on failure](#behaviour-on-failure)). The user sees "Invalid username or password" in all cases. None of them counts towards Keycloak's brute-force protection.
- **Watch the MFA rate by cause.** The pair of `rba-outcome` and `rba-decision` separates risk from defects: `(SCORED, MFA)` is risk, `(TOFU, MFA)` is a new user, `(SCORING_FAILED, MFA)` is a defect. Count these pairs in the log lines.

## Behaviour on failure
Two failure classes exist:

- **A risk source is unavailable or a setting of the risk step is invalid** (fail-closed): no score is computed and the login is escalated.
- **A single value cannot be resolved** (IP not in the GeoIP database, unparseable User-Agent, no RTT measurement): the feature gets the sentinel `__unresolved__` and the login is scored normally.

| What fails | Result for the login | How to recognise it |
|---|---|---|
| GeoIP files or lookup, User-Agent analysis, database while loading history or statistics, RTT store | User with OTP: second factor. User without OTP: denied. No history row | An `ERROR` line that names the source. A denied login also leaves a `LOGIN_ERROR` event with `rba_source_unavailable` |
| Invalid value in the [risk step settings](#risk-step-settings) | As above, for every login through this step | The `ERROR` line `RBA Config failure …` with the key and the value, at most every five minutes, and `RBA Config recovered …` after the correction. A denied login also leaves a `LOGIN_ERROR` event with `rba_config_invalid` |
| Engine error, inconsistent statistics | `MFA` | `outcome=SCORING_FAILED` in the decision line, `ERROR` in the log |
| History row cannot be written | Login succeeds, row missing | `ERROR` in the log |
| GeoIP reload | Previous databases stay in use | `RBA GeoIP reload failed, keeping previous databases.` |
| No statistics yet (new realm, before the first rebuild) | Not a failure. Every login is treated as without history: `MFA` | `outcome=TOFU` and `user_rows=0` in the decision line |

- **Three faults stop Keycloak from starting**, because only a restart repairs them: an invalid server-wide option, a User-Agent parser that cannot be built and a corrupt bundled FNN model. Missing GeoIP files do not stop it.
- **The check for a second factor recognises OTP only.** If your MFA sub-flow uses something else, such as WebAuthn, users without OTP are denied when a source is unavailable.

## Upgrading
Replace the JAR and remove the old one from `providers/`. Schema changes are applied at startup.

### From 0.1.0 to 0.2.0
The engine, the thresholds and the TOFU settings moved from `--spi-…` options to the [risk step settings](#risk-step-settings) in the Admin Console. The keys keep their names. The database schema does not change, and history, statistics and flow stay in use.

1. Note your values for the seven keys, then replace the JAR.
2. Enter them at the risk step **in every realm that uses the extension**. The options applied to all realms, the settings apply to one step. Until then the defaults apply, which never deny a login.
3. Remove the old options. They are ignored without a message.
4. Log in once per realm and check the line `RBA step effective: …`. The line `RBA initialized: …` no longer contains these settings.

If you evaluate events or logs, add the error `rba_config_invalid` and the outcome `CONFIG_INVALID` ([Behaviour on failure](#behaviour-on-failure)).

### Keycloak upgrades and removal
Before you upgrade Keycloak, test the new version with the extension. It uses SPIs that Keycloak treats as internal and may change without notice.

If you remove the extension, its five `RBA_*` tables and the table `DATABASECHANGELOG_RBA_ENTITY` stay in the database.

# Configuration
There are two levels:

- **[Risk step settings](#risk-step-settings)** decide what happens to a login. They are set in the Admin Console and stored in the realm.
- **Server-wide options** ([authenticator scope](#authenticator-scope), [statistics and retention](#statistics-and-retention)) apply to every realm and are read at startup. An invalid value stops the server from starting. **A key on the wrong scope or with a typo is ignored without a message.** Check the effective values in the startup lines `RBA initialized: …` and `RBA configuration: …`.

## Risk step settings
Open the settings (gear icon) of `Risk-based Authentication` in your flow. A change applies from the next login, without a restart.

| Setting | Key | Description | Default | Invalid if |
|---|---|---|---|---|
| Risk model | `rba-model` | Engine for users past TOFU: `SIMPLE`, `EXTEND`, `FNN` ([Choosing an engine](#choosing-an-engine)) | `EXTEND` | unknown |
| MFA risk threshold | `risk-threshold-mfa` | Score from which a second factor is required | `0.5` | not a number, outside 0.10 to 0.99 |
| Reject high-risk logins | `risk-threshold-reject-logins-activated` | Enables denial from the reject risk threshold | `false` | not `true` or `false` |
| Reject risk threshold | `risk-threshold-reject-logins` | Score from which the login is denied. Read only when denial is enabled | `0.8` | not a number, outside 0.10 to 0.99, not greater than the MFA risk threshold |
| TOFU mode | `tofu-mode` | Behaviour in the TOFU phase: `REQUIRE_MFA`, `LOG_AND_ALLOW`, `SIMPLE` ([New users](#new-users-tofu)) | `REQUIRE_MFA` | unknown |
| TOFU history threshold | `tofu-threshold` | Recorded logins in the statistics window from which the risk model scores | `12` | not a whole number, ≤ 0 |
| TOFU MFA risk threshold | `tofu-risk-threshold-mfa` | MFA threshold for the TOFU mode `SIMPLE`, checked in every mode. There is no reject threshold for TOFU, because TOFU never denies | `0.5` | not a number, outside 0.10 to 0.99 |

An empty field means the default. Decimal numbers need a dot. Leave Keycloak's own fields **Authenticator Reference** and **Authenticator Reference Max Age** empty: the risk check is not an authentication method.

> [!WARNING]
> Keycloak does not check these values when you save them. With an invalid value, every login through the step is escalated ([Behaviour on failure](#behaviour-on-failure)). Log in once after each change and check the line `RBA step effective: …` in the server log. Each node writes it at the first login through the step and whenever the effective settings change.

## Authenticator scope
`--spi-authenticator--rba-authenticator--<property>=`

| Property | Description | Default | Rejected at startup if |
|---|---|---|---|
| `max-history-rows` | Upper bound on history rows read per login. Set high on purpose: a low value scores users on a truncated sample | `10000` | ≤ 0 |
| `country-db-path` | GeoLite2 Country file | `/opt/keycloak/data/geoip/GeoLite2-Country.mmdb` | - (a missing file escalates logins) |
| `asn-db-path` | GeoLite2 ASN file | `/opt/keycloak/data/geoip/GeoLite2-ASN.mmdb` | - (as above) |
| `geoip-reload-interval-minutes` | How often each node checks the GeoIP files for changes | `15` | ≤ 0 |
| `rtt-enabled` | Round-trip time: scoring, script delivery and endpoint ([Round-trip time](#round-trip-time-optional)) | `false` | - |

## Statistics and retention
`--spi-jpa-entity-provider--rba-entity-provider--<property>=`

| Property | Description | Default | Rejected at startup if |
|---|---|---|---|
| `lookback-days` | Statistics window: how far back history and aggregates reach. Takes effect with the next rebuild. Also your retention period, see [Data protection](#data-protection-and-retention) | `1780` | ≤ 0 |
| `rebuild-interval-minutes` | Interval of the statistics rebuild. Logins since the last rebuild are invisible to scoring | `120` | ≤ 0. Warns above a tenth of the window or below 3 |
| `retention-days` | Age after which history and failure rows are deleted | `lookback-days` + rebuild interval in whole days, rounded up + 1, i.e. `1782` | ≤ 0, shorter than `lookback-days` plus one rebuild interval |
| `retention-interval-minutes` | Interval of the deletion job | `120` | ≤ 0 |

# Data protection and retention
The extension stores a profile of login contexts per user: time, IP address, country, ASN and User-Agent, in plaintext. [DATA-MODEL.md](docs/DATA-MODEL.md#personal-data) lists the personal data per table.

- **Retention.** Logins are kept for `retention-days`, by default 1782 days, which is about five years. This is not a recommendation. Set `lookback-days` to what you can justify, the default of `retention-days` follows it.
- **Deletion.** Deleting a realm or a user in Keycloak deletes their rows. Not verified: users removed from an external user store without being deleted through Keycloak.
- **Logs.** The extension logs user IDs at `INFO`, `WARN` and `ERROR`, and IP addresses and User-Agent strings at `DEBUG`. Deleting a user does not reach log files.
- **Pseudonymisation is not implemented.**

# Development
With JDK 21, `./mvnw package` in `rba-provider/` builds the JAR, and `./mvnw verify` runs the same checks as CI. [ARCHITECTURE.md](docs/ARCHITECTURE.md#2-building-blocks) describes the structure of the code. [AI-USAGE.md](docs/AI-USAGE.md) explains the role of AI in the development.

For a local Keycloak with PostgreSQL and `geoipupdate` in Docker Compose, copy `.env.example` to `.env`, fill it in and run:

```shell
mkdir -p geoip-data
./deploy.sh
```

The script builds the JAR and starts the stack. The Admin Console is at `http://localhost:8082/admin`.

## Setup script for test realms
`scripts/setup-realm.sh` prepares an existing realm for a test. It needs `jq`. `scripts/kcadm.sh` passes its calls on to the `keycloak-dev` container. Export `KC_BOOTSTRAP_ADMIN_USERNAME` and `KC_BOOTSTRAP_ADMIN_PASSWORD` with the values from `.env`, then run:

```shell
KCADM=./scripts/kcadm.sh ./scripts/setup-realm.sh <realm>
```

The script
- adds `rba-history-writer` to the event listeners of the realm and keeps the existing ones,
- enables the required action **Configure OTP**,
- copies the flow `browser` to `rba-browser`, adds the steps from the [layout](#authentication-flow-layout) and disables the copied 2FA sub-flow. `RBA RTT Prepare` is always added and does nothing while RTT is off.

It takes about a minute. If it stops with an error, fix the cause and run it again.

The script does not bind the flow, because that changes the login of every user in the realm. Check the flow and the [GeoIP databases](#geoip-databases), then bind it in the Admin Console or with:

```shell
./scripts/kcadm.sh update realms/<realm> -s browserFlow=rba-browser
```

For production, set up the realm with your own tooling and use the [Activation Checklist](#activation-checklist) as the reference.

# Citation and acknowledgements
To cite this extension, use **Cite this repository** on the repository page. The citation data is in [CITATION.cff](CITATION.cff).

[1] Stephan Wiefling, Paul René Jørgensen, Sigurd Thunem, Luigi Lo Iacono: *Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online Service.* ACM Transactions on Privacy and Security 26(1), Article 6, 2022. https://doi.org/10.1145/3546069

[2] Stephan Wiefling, Luigi Lo Iacono, Markus Dürmuth: *Is This Really You? An Empirical Study on Risk-Based Authentication Applied in the Wild.* ICT Systems Security and Privacy Protection (IFIP SEC 2019), pp. 134–148. https://doi.org/10.1007/978-3-030-22312-0_10

[3] David Mandell Freeman, Sakshi Jain, Markus Dürmuth, Battista Biggio, Giorgio Giacinto: *Who Are You? A Statistical Approach to Measuring User Authenticity.* NDSS 2016. https://doi.org/10.14722/ndss.2016.23240

[4] Daniel Rotter, Tim Schwabe, Markus Dürmuth: *That's not you! Applying Neural Networks to Risk-Based Authentication to Detect Suspicious Logins.* AISec '25, pp. 100–110. https://doi.org/10.1145/3733799.3762970

# License
Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 Yannik Glatthaar. Developed as part of a master's thesis at Justus Liebig University Giessen ([NOTICE](NOTICE)).

- **FNN weights:** `fnn-rba-rotter-2025` is not covered by the Apache License. It is redistributed with the permission of Daniel Rotter [4]. Read [Limits of the bundled FNN model](#limits-of-the-bundled-fnn-model) before enabling it.
- **Bundled libraries:** uap-java with the uap-core patterns, SnakeYAML, Apache Commons Collections, Jackson and the MaxMind GeoIP2 API, each under its own licence.
- **GeoLite data:** not included. Attribution in [GeoIP Databases](#geoip-databases).
