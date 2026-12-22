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
  - [Build](#build)
  - [Activation Checklist](#activation-checklist)
  - [Authentication Flow Layout](#authentication-flow-layout)
  - [Reverse proxy and client IP](#reverse-proxy-and-client-ip)
  - [Post-install verification](#post-install-verification)
- [Operation](#operation)
  - [Choosing an engine](#choosing-an-engine)
    - [Limits of the bundled FNN model](#limits-of-the-bundled-fnn-model)
  - [New users (TOFU)](#new-users-tofu)
  - [Round-trip time (optional)](#round-trip-time-optional)
  - [Logging and events](#logging-and-events)
  - [Behaviour on failure](#behaviour-on-failure)
  - [Upgrading](#upgrading)
- [Configuration](#configuration)
  - [Authenticator scope](#authenticator-scope)
  - [Statistics and retention](#statistics-and-retention)
  - [RTT providers](#rtt-providers)
- [Data protection and retention](#data-protection-and-retention)
- [Development](#development)
- [Citation and acknowledgements](#citation-and-acknowledgements)
- [License](#license)

# Risk Based Authentication for Keycloak
RBA enables dynamic MFA: for every login attempt a risk score is calculated, and a high risk score triggers an MFA challenge. This strengthens password logins while asking for a second factor only on suspicious logins, far less often than always-on MFA [1]. Large online services (Big Tech) use RBA [2].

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
Test realm setup with default settings, for Keycloak 26.3 and newer. On an older version, read [Keycloak 26.2 and older](#keycloak-262-and-older) first. For production, see [Installation](#installation).

Steps 1 and 2 add the extension to an existing Keycloak. To try it with the reference setup of this repository instead (PostgreSQL, `geoipupdate` and Keycloak in Docker Compose), you need Docker with Compose and JDK 21. Copy `.env.example` to `.env`, set the passwords and your MaxMind account ID and license key ([GeoIP Databases](#geoip-databases)), then create the database directory, build and start:

```shell
mkdir -p geoip-data
./deploy.sh
```

The script builds the JAR, copies it to `keycloak/providers/` and starts the stack. `geoipupdate` downloads the databases into `geoip-data/`. If the directory does not exist, Docker creates it owned by `root`, and placing database files there by hand needs `root`. The Admin Console is then at `http://localhost:8082/admin`. Log in with `KC_BOOTSTRAP_ADMIN_USERNAME` and `KC_BOOTSTRAP_ADMIN_PASSWORD` from `.env`. This admin is temporary: create a permanent one. Continue with step 3.

1. Download `risk-based-authentication-<version>.jar` from the [latest release](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/releases/latest) and the GeoIP databases ([GeoIP Databases](#geoip-databases)). To build the JAR yourself, see [Build](#build).
2. Mount the JAR into `/opt/keycloak/providers/` and the databases into `/opt/keycloak/data/geoip/`, as in the reference setup (`docker-compose.yml`):

   ```yaml
   volumes:
     - ./keycloak/providers:/opt/keycloak/providers
     - ./geoip-data:/opt/keycloak/data/geoip:ro
   ```

   No `--spi-…` option is required. Without options the extension uses engine EXTEND, asks for a second factor from a score of 0.5 and never denies ([Configuration](#configuration)). The startup log shows `RBA GeoIpService successfully initialized.` and one line `RBA initialized: …` with the version and the effective settings.

3. Set up the realm in the Admin Console:
   1. Enable the event listener `rba-history-writer` (**Realm settings**, **Events**). Keep the existing listeners.
   2. Duplicate the `browser` flow. In its forms sub-flow, add `Risk-based Authentication` after `Username Password Form` as **Required**.
   3. In the sub-flow `Browser - Conditional 2FA` below it, delete `Condition - user configured` and add `Condition - RBA requires MFA` as **Required**. Conditions are combined with AND, so keeping both skips the second factor for users without OTP.
   4. In the same sub-flow, change `OTP Form` from **Alternative** to **Required**. Otherwise users without OTP cannot log in.
   5. Enable the required action **Configure OTP**.
   6. Bind the copy as browser flow. Binding changes the login of every user in the realm, so review the flow first ([Authentication Flow Layout](#authentication-flow-layout)).

   The [Activation Checklist](#activation-checklist) shows how to verify each step.

4. Log in. A user's first login always requires a second factor, because there is no history to score yet. Afterwards this query returns the new row:

   ```sql
   SELECT ts, ip_address, ip_country, ua_browser FROM rba_login_history ORDER BY ts DESC LIMIT 1;
   ```

   In the reference setup, open a SQL prompt with `docker compose exec db psql -U keycloak keycloak` (user and database from `.env`).

   If it does not, the flow binding, the RBA step or the event listener is missing.

## Help and Community
Documentation: this README, with details in [ARCHITECTURE.md](docs/ARCHITECTURE.md), [FEATURES.md](docs/FEATURES.md), [ENGINES.md](docs/ENGINES.md) and [DATA-MODEL.md](docs/DATA-MODEL.md).

Report a security problem: see [SECURITY.md](SECURITY.md).

Issues: [GitHub Issues](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/issues). Do not report security problems there.

Known issues:
- **The `LOGIN` event of a login with an OTP page carries no `rba-*` details.** The OTP prompt and the OTP enrolment are answered in a second request, and Keycloak writes the event there. The decision itself, the second factor and the history row are not affected. The server log has the decision ([Logging and events](#logging-and-events)).
- **Only the browser flow is supported.** Risk scoring is supported and tested in the browser login flow only. Other flows, such as direct grant, are not yet supported. A session continued through the SSO cookie is not scored: someone with a valid session is already authenticated, and only the credential login is evaluated (see [Authentication Flow Layout](#authentication-flow-layout)). Scoring of SSO continuations is planned for a later version.

# Installation
## Compatibility
This README describes Keycloak 26.3 and newer. The latest version tested is 26.8.4. Older versions work with the changes under [Keycloak 26.2 and older](#keycloak-262-and-older).

| Component | Tested | Notes |
|---|---|---|
| Keycloak | 26.8.4, 26.7.5, 26.6.4, 26.5.7, 26.4.7, 26.3.5 | Set up as described in this README. |
| | 26.2.5, 26.1.4, 26.0.8, 25.0.6 | [Different setup](#keycloak-262-and-older). |
| | 24.0.5 | Does not start with the extension: the official image runs on Java 17. |
| Java | 21 | The JAR is compiled for Java 21. Keycloak must run on Java 21 or newer. |
| Database | PostgreSQL 16 | Reference setup. |
| | H2 | Automated tests only. Keycloak itself does not support H2 in production. |
| | MySQL, MariaDB, Oracle, Microsoft SQL Server | Untested. The tables are created through Liquibase, as Keycloak creates its own. The statistics maintenance (`VACUUM (ANALYZE)`) runs on PostgreSQL only and is skipped elsewhere. |

The Keycloak versions were tested by hand in the official container image with PostgreSQL 16, with the JAR of release 0.1.0 (built against Keycloak 26.1.4) and with a development build against 26.8.4.

The build uses Keycloak 26.8.4. CI (`.github/workflows/ciTesting.yaml`) builds and tests every commit against Keycloak 26.1.4, 26.3.5 and 26.8.4 with JDK 21, with the persistence tests on H2. Anything not listed as tested here is untested, not unsupported.

### Keycloak 26.2 and older

> [!WARNING]
> Write the options with single hyphens. Keycloak up to 26.2 ignores the format with `--` without a message, and the extension runs with its defaults.

| | Keycloak 26.3 and newer | Keycloak 26.2 and older |
|---|---|---|
| Options of the authenticator | `--spi-authenticator--rba-authenticator--<property>=` | `--spi-authenticator-rba-authenticator-<property>=` |
| Options for statistics and retention | `--spi-jpa-entity-provider--rba-entity-provider--<property>=` | `--spi-jpa-entity-provider-rba-entity-provider-<property>=` |
| Switch for the RTT endpoint | `--spi-realm-restapi-extension--rba-rtt--enabled=` | `--spi-realm-restapi-extension-rba-rtt-enabled=` |
| Conditional sub-flow in a copy of the `browser` flow | `Browser - Conditional 2FA`, `OTP Form` is **Alternative** and must be changed to **Required** | `Browser - Conditional OTP`, `OTP Form` is already **Required** |

## GeoIP Databases
The country and ASN features come from two MaxMind GeoLite databases, read as local files. Without them no login can be scored, and every login is escalated: second factor where one is configured, denial otherwise.

1. Create a MaxMind account and a license key (free).
2. Download `GeoLite2-Country` and `GeoLite2-ASN` with `geoipupdate` on a schedule. The reference setup updates weekly.
3. Mount the directory read-only at `/opt/keycloak/data/geoip/`, or set `country-db-path` and `asn-db-path`.

Changed files are reloaded every `geoip-reload-interval-minutes` (default 15) without a restart, including files that appear only after startup. Each node reloads for itself. Do not make Keycloak's start depend on the updater's health check: a stale database is usable, a missing one is handled ([Behaviour on failure](#behaviour-on-failure)).

> [!IMPORTANT]
> The GeoLite licence requires you to replace old copies within 30 days of an update, and it does not allow passing the files on. Mount them, do not put the `.mmdb` files into a repository, a published image or a JAR.

This product includes GeoLite data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com). The databases are not distributed with this extension. Each operator downloads them under their own MaxMind account.

## Build
Every [release](https://github.com/Lankyie/Risk-Based-Authentication-for-Keycloak/releases) carries the built JAR. Building it yourself requires JDK 21.

```shell
cd rba-provider
./mvnw package
```

Deploy `rba-provider/target/risk-based-authentication-<version>.jar`. It contains all dependencies, relocated. `./mvnw verify` runs the same checks as CI.

Copy the JAR into `providers/` by name. With an optimized image, run `kc.sh build` after copying. The extension creates its five tables in Keycloak's own database at startup.

## Activation Checklist
Each step fails silently when missed.

| # | Step | How to verify | If missed |
|---|---|---|---|
| 1 | GeoIP databases mounted | Startup log: `RBA GeoIpService successfully initialized.` | Every login escalated: second factor or denial |
| 2 | Event listener `rba-history-writer` enabled for the realm | History row after login ([Quick start](#quick-start), step 4) | No history is written, scoring has no data. Logged once per realm and node: `RBA History writer listener 'rba-history-writer' is not configured for realm …` |
| 3 | Own copy of the browser flow bound | The realm's browser flow is the copy | No scoring |
| 4 | `Risk-based Authentication` in the forms sub-flow after the password form, **Required** | History row after login | No scoring. As *Alternative*, the step is skipped |
| 5 | No **Required** execution at the top level of the flow | No `REQUIRED and ALTERNATIVE elements at same level!` in the log | Cookie SSO disabled. With the RBA step at the top level, every login fails |
| 6 | Conditional sub-flow after the RBA step with `Condition - RBA requires MFA` and `OTP Form`, both **Required**, without `Condition - user configured` | Decision `MFA` shows the OTP prompt, and a user without OTP gets the OTP setup | Decision `MFA` behaves like `ALLOW`. If only `Condition - user configured` is left in, this affects users without OTP. With `OTP Form` as *Alternative*, the default in a copy of the `browser` flow, users without OTP get an error page (HTTP 400) and the log shows `KC-SERVICES0013: Failed authentication` |
| 7 | Required action **Configure OTP** enabled | A user without OTP gets the OTP setup | Users without OTP fail at the OTP step, in a new realm all of them |
| 8 | *(measurement)* **Save events** on | Stored login events carry `rba-outcome` | Decisions only in the server log. Logged once per realm and node |
| 9 | *(RTT only)* `rtt-enabled=true`, `RBA RTT Prepare` directly before the password form, login theme `rba-rtt` or `scripts=js/rba-rtt.js` in your own theme | Login page and retry page load `js/rba-rtt.js` | Every login gets the RTT sentinel |

## Authentication Flow Layout
The built-in `browser` flow has only alternatives at the top level. A single **Required** execution at that level disables every alternative there, including the cookie. The RBA step therefore goes into the forms sub-flow:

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

The other top-level alternatives of the built-in flow stay as they are.

## Reverse proxy and client IP
The IP, country and ASN features use the client address resolved by Keycloak. The extension does not read forwarding headers itself, so the proxy configuration decides whether these features can be forged.

- Behind a proxy, set `--proxy-headers=xforwarded` or `forwarded`. Without it, all logins share the proxy's address, and the three features carry no signal.
- Keycloak must be reachable only through the proxy. Restrict the accepted senders with `--proxy-trusted-addresses`.
- The first proxy must overwrite `X-Forwarded-For`, not append to it: `$proxy_add_x_forwarded_for` keeps a value the client sent.

## Post-install verification
Each item corresponds to a failure that is otherwise invisible.

| # | Check | Expected |
|---|---|---|
| 1 | Startup log | `RBA GeoIpService successfully initialized.` and `RBA UserAgentAnalyzer successfully initialized.`, no `failed to initialize`. Six WARN lines `KC-SERVICES0047: … is implementing the internal SPI …`, one per provider of the extension, are expected |
| 2 | Database | Tables `rba_login_history`, `rba_login_failure`, `rba_stat_node`, `rba_stat_parent`, `rba_stat_global` exist |
| 3 | Realm event listeners | `rba-history-writer` is listed |
| 4 | Test login, then a second client in the same browser session | Exactly one new row in `rba_login_history`. The SSO login adds none |
| 5 | Login from a different network | A different `ip_address` value |
| 6 | After the first rebuild | `rba_stat_global` holds a row for the realm with plausible counts |
| 7 | First login of a test user without OTP | OTP setup is shown, and the log line `RBA decision: …` ends with `user_rows=0`. A failure at the OTP step means *Configure OTP* is disabled (checklist step 7) or `OTP Form` is not **Required** (checklist step 6) |

# Operation
## Choosing an engine
Set with `rba-model` ([Authenticator scope](#authenticator-scope)). The engine applies to all realms and scores users past the [TOFU phase](#new-users-tofu).

| | SIMPLE | EXTEND (default) | FNN |
|---|---|---|---|
| Uses | IP address and User-Agent string, seen before by this user or not | All features, weighted, against the user's history and the realm statistics | Likelihoods of seven features from the user's history and the realm statistics, combined by a neural network |
| Score | 0, 0.5 or 1 | 0 to 1 | 0 to 1 |
| Needs | The user's history | User history and realm statistics | User history and realm statistics, at least about 500 users |
| Uses RTT | no | yes, with `rtt-enabled=true` | no |
| Choose when | A decision that can be explained per login matters more than resolution | General use | Not in production, see below |

With `rtt-enabled=true`, SIMPLE and FNN store the measurement, but it does not reach their score. Switching the engine changes the score distribution. Re-tune the thresholds afterwards. [ENGINES.md](docs/ENGINES.md) explains how each engine computes its score.

### Limits of the bundled FNN model

> [!WARNING]
> **Select `rba-model=FNN` in production at your own risk.** The bundled weights come from Rotter et al. [4] and were trained on a specific population. In the authors' words they are optimised for a fixed dataset and are not proven to be safe for use on every dataset.

| | |
|---|---|
| Name | `fnn-rba-rotter-2025` |
| Source | Rotter, Schwabe, Dürmuth, AISec '25 [4] |
| Architecture | 16 inputs, 5 hidden layers of 48 (leaky ReLU, slope 0.3), 1 output (sigmoid), 10 273 parameters |
| Artefact hash | `92ed6e94f780782a5486866d32a997fd8a591f078043931bda04aad4510f2ca4` |

The sixteen inputs are the likelihoods of the seven features in the user's history and in the realm statistics, plus two population ratios. The statistics underneath are your own data. The network only replaces how they are combined.

**1. The weights are fitted to another population.** The inputs are likelihoods and depend on how your users' feature values are distributed. A different population shifts the operating point, not only the score.
*What to do:* treat the thresholds as uncalibrated. Run the engine on a staging realm with realm-scale statistics and compare its score distribution against EXTEND on the same traffic for testing. Contact the contributors for assistance.

**2. There is a realm-size floor.** Two inputs are population ratios: the user's share of all logins and `1 / number of users`. They are the most sensitive inputs. With the feature likelihoods held at reference values:

| Users in realm | 10 000 | 1 000 | 500 | 100 | 50 |
|---|---|---|---|---|---|
| Score | 0.691 | 0.632 | 0.573 | 0.019 | 1.0e-04 |

Below about 500 users the score collapses for every login, regardless of risk. A realm with few recorded logins has the same effect.
*What to do:* do not enable FNN in a small or new realm. No threshold compensates for this, because the collapse happens before the threshold is applied.

**3. Transferability has not been demonstrated, and cannot be measured in production.** Recalibration needs labelled attacks. Production traffic has none. The thresholds sit behind the network and can move a shifted distribution, not repair it.
*What to do:* if you need a model fitted to your population, that requires labelled data and new training. Until then, use EXTEND.

**4. The model is public, and a neural network is not monotone in its inputs.** EXTEND always scores less conspicuous values lower. A network can have pockets: input combinations that score lower than more suspicious ones. With the weights public, an attacker can search for such pockets offline, without login attempts. The victim's own history stays unknown to them, but the realm-wide likelihoods of common browsers, systems and countries are easy to estimate.
*What to do:* do not treat a low FNN score as stronger evidence than a low EXTEND score. Where that matters, use EXTEND.

With `rba-model=FNN` the extension loads the bundled model at startup and logs a warning. There is no setting for another model file, and a corrupt bundled model stops the server from starting, unless further code was altered. Every decision the network computed carries the event detail `rba-model=FNN fnn-rba-rotter-2025@<artefact hash>`.

## New users (TOFU)
A user counts as new while they have fewer than `tofu-threshold` (default 12) recorded logins in the statistics window. The count is taken from the last statistics rebuild.

| Recorded logins | Behaviour |
|---|---|
| 0 | Always `MFA`, not scored, whatever `tofu-mode` says. A user without a second factor is taken through OTP enrolment |
| 1 to `tofu-threshold` − 1 | `tofu-mode` decides |
| `tofu-threshold` or more | `rba-model` scores |

| `tofu-mode` | Behaviour in the TOFU phase |
|---|---|
| `REQUIRE_MFA` (default) | Second factor on every login, not scored, recorded |
| `LOG_AND_ALLOW` | Allowed, not scored, recorded |
| `SIMPLE` | Scored by SIMPLE against `tofu-risk-threshold-mfa`. Never denies, because an ordinary user on a new device in a new network already reaches 1.0. recorded |

TOFU cannot be switched off. `tofu-threshold=1` is the minimum and leaves the second factor for the login without history.

What it costs:

- **The first enrolment is trust on first use.** Whoever first logs in with a valid password enrols the second factor. Protect initial credentials: temporary passwords and a delivery channel you trust.
- **Installing into an existing realm starts an enrolment wave.** Every user without a second factor enrols at their next login. Announce it.
- **New logins are invisible until the next rebuild.** A user keeps getting the TOFU treatment until the rebuild after their first logins. A shorter `rebuild-interval-minutes` narrows this.
- **A user absent longer than `lookback-days` counts as new again.**

## Round-trip time (optional)
A script on the login page sends a chain of requests to `/realms/{realm}/rba-rtt/`. The server measures the intervals with its own clock and takes the minimum of at least three rounds. Its bucket becomes a feature for EXTEND.

To enable: `rtt-enabled=true`, `RBA RTT Prepare` directly before the password form, and the login theme `rba-rtt` or the line `scripts=js/rba-rtt.js` in your own login theme (checklist step 9). A login without a usable measurement gets the sentinel and a higher score.

What it costs:

- **It can be imitated.** A client can lengthen the measurement but not shorten it. An attacker with a host close to the victim's usual network produces a matching value.
- **Behind a CDN it measures the distance to the edge node**, not to Keycloak. Leave it off there.
- **It moves the score scale.** Thresholds tuned without RTT are not valid with it. Re-tune after switching.
- **Users who block JavaScript score consistently higher.** The server cannot tell them apart from a client that refuses the measurement.
- **The endpoint is rate limited per source network**: IPv4 address or IPv6 `/64`, 24 requests burst, 96 per minute, at most 10 000 tracked networks per node, `429` above the limit. A `429` means a higher score, not a failed login. Users behind one NAT share a budget. Add a second limit for `/realms/*/rba-rtt/` at your reverse proxy. The built-in limit does not hold against an attacker who rotates through many networks.

With `de.jlu.rba` at `DEBUG`, a login without a measurement logs `RBA RTT: measurement unresolved for realm=… user=…: reason=…`. Reasons: `MISSING_FIELD`, `INVALID_NONCE`, `UNKNOWN_NONCE`, `IP_MISMATCH`, `INCOMPLETE_ROUNDS`, `IMPLAUSIBLE`, `STORE_UNAVAILABLE`. `MISSING_FIELD` on nearly every login means the script is not delivered.

## Logging and events
The risk step writes these details into the Keycloak event of its request. They are queryable once **Save events** is on (checklist step 8).

| Detail | Values | Meaning |
|---|---|---|
| `rba-outcome` | `SCORED`, `TOFU`, `SOURCE_UNAVAILABLE`, `SCORING_FAILED` | How the decision was reached |
| `rba-decision` | `ALLOW`, `MFA`, `REJECT` | The decision |
| `rba-score` | `0.000000` to `1.000000` | Absent when nothing was scored |
| `rba-model` | `SIMPLE`, `EXTEND`, `FNN <name>@<hash>` | The engine that computed the risk score
| `rba-user-rows` | number | The user's history rows the decision rests on. `0` means no history |
| `rba-tofu-mode` | `REQUIRE_MFA`, `LOG_AND_ALLOW`, `SIMPLE` | Present when TOFU applied |

Denials are `LOGIN_ERROR` events with the error `rba_rejected` (score above the reject threshold) or `rba_source_unavailable` (see [Behaviour on failure](#behaviour-on-failure)). The user sees "Invalid username or password" in both cases. Neither counts towards Keycloak's brute-force protection.

**MFA rate by cause.** The pair of outcome and decision separates risk from defects. `(SCORED, MFA)` is risk. `(TOFU, MFA)` is a new user. `(SCORING_FAILED, MFA)` is a defect. A rising MFA rate looks the same in all three cases if you only count prompts. Count these pairs in the log lines. The events give the other decisions and, as rows without an outcome, the logins with an OTP page together with those continued through SSO. On PostgreSQL:

```sql
SELECT d ->> 'rba-outcome' AS outcome, d ->> 'rba-decision' AS decision, count(*)
FROM (SELECT coalesce(details_json_long_value, details_json)::json AS d
      FROM event_entity WHERE type = 'LOGIN' AND realm_id = '<realm-id>') e
GROUP BY 1, 2 ORDER BY 3 DESC;
```

## Behaviour on failure
Two failure classes exist:

- **A risk source is unavailable** (fail-closed): no score is computed and the login is escalated. The reject threshold plays no part, because a failed source says nothing about risk.
- **A single value cannot be resolved** (IP not in the GeoIP database, unparseable User-Agent, no RTT measurement): the feature gets the sentinel `__unresolved__` and the login is scored normally.

| What fails | Result for the login | How to recognise it |
|---|---|---|
| GeoIP files missing or unreadable, GeoIP lookup I/O error, User-Agent analysis error, database error while loading history or statistics | User with OTP: second factor. User without OTP: denied, not counted towards brute-force protection. No history row | `rba-outcome=SOURCE_UNAVAILABLE` or `LOGIN_ERROR` with `rba_source_unavailable`. `ERROR`: `RBA stats failure …` or `RBA GeoIP failure …` (throttled, see below), `RBA UserAgent analysis failure`. Startup: `RBA GeoIP failed to initialize GeoIpService. GeoIP lookup will be disabled.` |
| RTT store (only with `rtt-enabled=true`) | As above, only for logins with a measurement | `ERROR`: `RBA RTT store remove failed …` |
| Engine error | `MFA` | `rba-outcome=SCORING_FAILED` with `rba-model`, `ERROR` in the log |
| Statistics inconsistent | `MFA` | `rba-outcome=SCORING_FAILED` without `rba-model`. `ERROR`: `RBA Stats failed to load global stats snapshot or user history for realm=…` |
| History row cannot be written | Login succeeds, row missing | `ERROR` in the log |
| GeoIP reload | Previous databases stay in use | `RBA GeoIP reload failed, keeping previous databases.` |
| No statistics yet (new realm, before the first rebuild) | Not a failure. Every login is treated as without history: `MFA` | `rba-outcome=TOFU`, `rba-user-rows=0` |

**Log lines during an outage.** A failed statistics load and a failed GeoIP source are logged at most once every five minutes, so that an outage does not write one stack trace per login:

```text
ERROR [de.jlu.rba.authentication.RbaAuthenticator] RBA stats failure [realm=<realm-id>]: failed to load stats or history. Escalating as SOURCE_UNAVAILABLE (suppressed=0)
ERROR [de.jlu.rba.authentication.RbaAuthenticator] RBA stats failure [realm=<realm-id>]: failed to load stats or history. Escalating as SOURCE_UNAVAILABLE (suppressed=2 since 2026-12-19T23:46:38Z)
INFO  [de.jlu.rba.authentication.RbaAuthenticator] RBA stats recovered [realm=<realm-id>]: suppressed=0, last error at 2026-12-19T23:51:45Z
```

- The first failure is logged at once, followed by the exception and its stack trace. Further failures within five minutes are only counted. The first failure after five minutes logs the line again, with the number of failures suppressed since the previous line.
- The first successful attempt afterwards logs the `recovered` line at INFO. An outage therefore starts with a `failure` line and ends with a `recovered` line. A `failure` line without a later `recovered` line means the source is still failing.
- Statistics failures are counted per realm. GeoIP failures are counted once per node, with the reason `GeoIpComponent unavailable since startup` or `GeoIP database lookup execution failed`. The recovery line is `RBA GeoIP recovered: …`.
- The counters are kept in memory on each node. In a cluster every node logs its own lines, and a restart resets them.
- Not throttled: `RBA UserAgent analysis failure`, the RTT store, inconsistent statistics and engine errors. Each failing login logs its own line.
- Hibernate logs every failed database statement itself, also without throttling, under the category `org.hibernate.engine.jdbc.spi.SqlExceptionHelper`: a WARN `SQL Error: …, SQLState: …` and an ERROR with the database message. During a database outage, expect these two lines for every login that reaches the risk step. The same category carries Keycloak's own database errors.

Three faults stop Keycloak from starting, because only a restart repairs them: an invalid setting, a User-Agent parser that cannot be built and, with `rba-model=FNN`, a corrupt bundled FNN model. Missing GeoIP files do not stop it.

The check for a second factor recognises OTP only. If your MFA sub-flow uses something else, such as WebAuthn, users without OTP are denied when a source is unavailable.

GeoIP files that appear or are repaired later are picked up by the next reload. No restart is needed.

## Upgrading
1. Replace the JAR by name and remove the old one from `providers/`.
2. With an optimized image, run `kc.sh build`.
3. Start. Schema changes are applied by the extension's Liquibase changelog at startup.
4. Check the startup lines and run the [Post-install verification](#post-install-verification).

Upgrading Keycloak: the extension uses SPIs that Keycloak treats as internal and may change without notice. Test every new Keycloak version before production ([Compatibility](#compatibility)). An upgrade from 26.1.4 to 26.8.4 on the same database was tested once: the flow and the history were kept, and the next login was scored. When you move from 26.2 or older to a newer version, the options with single hyphens keep working. Change them to the format with `--` after the upgrade, not before ([Keycloak 26.2 and older](#keycloak-262-and-older)).

Removing the extension: the five `RBA_*` tables and the extension's Liquibase changelog table `DATABASECHANGELOG_RBA_ENTITY` stay in the database. Drop them yourself if you want the data gone.

# Configuration
All settings are server-wide and apply to every realm. They are read once at startup and validated. An invalid value stops the server from starting. A change takes effect at the next start. In a cluster, set the same values on every node.

| Scope | Provider | Option prefix |
|---|---|---|
| `authenticator` | `rba-authenticator` | `--spi-authenticator--rba-authenticator--<property>=` |
| `jpa-entity-provider` | `rba-entity-provider` | `--spi-jpa-entity-provider--rba-entity-provider--<property>=` |
| `authenticator` | `rba-rtt-prepare` | no settings of its own |
| `realm-restapi-extension` | `rba-rtt` | no settings of its own |

> [!WARNING]
> Keycloak 26.2 and older need single hyphens instead of `--` and ignore this format without a message ([Keycloak 26.2 and older](#keycloak-262-and-older)).

Use the `--spi-…` options. The mapping of provider IDs with hyphens to `KC_SPI_…` environment variables has changed between Keycloak releases.

A key on the wrong scope or with a typo is ignored without a message. Check the effective values in the startup lines `RBA initialized: …` (authenticator scope) and `RBA configuration: …` (statistics and retention). [ARCHITECTURE.md](docs/ARCHITECTURE.md#55-configuration) explains how the settings are read.

## Authenticator scope
`--spi-authenticator--rba-authenticator--<property>=`

| Property | Description | Default | Rejected at startup if |
|---|---|---|---|
| `rba-model` | Engine for users past TOFU: `SIMPLE`, `EXTEND`, `FNN` ([Choosing an engine](#choosing-an-engine)) | `EXTEND` | blank or unknown. With `FNN`: the bundled model cannot be loaded |
| `risk-threshold-mfa` | Score from which a second factor is required | `0.5` | not a number, outside 0.10 to 0.99 |
| `risk-threshold-reject-logins-activated` | Enables denial above `risk-threshold-reject-logins` | `false` | - |
| `risk-threshold-reject-logins` | Score from which the login is denied. Read only when denial is enabled | `0.8` | not a number, outside 0.10 to 0.99, not greater than `risk-threshold-mfa` |
| `tofu-mode` | Behaviour in the TOFU phase: `REQUIRE_MFA`, `LOG_AND_ALLOW`, `SIMPLE` ([New users](#new-users-tofu)) | `REQUIRE_MFA` | blank or unknown |
| `tofu-threshold` | Recorded logins in the statistics window from which `rba-model` scores | `12` | ≤ 0 |
| `tofu-risk-threshold-mfa` | MFA threshold for `tofu-mode=SIMPLE` | `0.5` | not a number, outside 0.10 to 0.99 |
| `max-history-rows` | Upper bound on history rows read per login. Set high on purpose: a low value scores users on a truncated sample | `10000` | ≤ 0 |
| `country-db-path` | GeoLite2 Country file | `/opt/keycloak/data/geoip/GeoLite2-Country.mmdb` | - (a missing file escalates logins) |
| `asn-db-path` | GeoLite2 ASN file | `/opt/keycloak/data/geoip/GeoLite2-ASN.mmdb` | - (as above) |
| `geoip-reload-interval-minutes` | How often each node checks the GeoIP files for changes | `15` | ≤ 0 |
| `rtt-enabled` | Round-trip time: scoring, script delivery and endpoint ([Round-trip time](#round-trip-time-optional)) | `false` | - |

There is no reject threshold for TOFU, because TOFU never denies. `tofu-risk-threshold-reject-logins` and `tofu-risk-threshold-reject-logins-activated` are ignored and logged as a warning.

## Statistics and retention
`--spi-jpa-entity-provider--rba-entity-provider--<property>=`

| Property | Description | Default | Rejected at startup if |
|---|---|---|---|
| `lookback-days` | Statistics window: how far back history and aggregates reach. Takes effect with the next rebuild. Also your retention period, see [Data protection](#data-protection-and-retention) | `1780` | ≤ 0 |
| `rebuild-interval-minutes` | Interval of the statistics rebuild. Logins since the last rebuild are invisible to scoring | `120` | ≤ 0. Warns above a tenth of the window or below 3 |
| `retention-days` | Age after which history and failure rows are deleted | `lookback-days` + rebuild interval in whole days, rounded up + 1, i.e. `1782` | ≤ 0, shorter than `lookback-days` plus one rebuild interval |
| `retention-interval-minutes` | Interval of the deletion job | `120` | ≤ 0 |

Rebuild and deletion also run once at startup. The rebuild runs on one node per interval and is skipped at startup when the aggregate is younger than half the interval.

## RTT providers
`RBA RTT Prepare` and the endpoint `rba-rtt` read `rtt-enabled` from the `rba-authenticator` scope. `rtt-enabled` in their own scopes is ignored and logged as a warning. `--spi-realm-restapi-extension--rba-rtt--enabled=false` keeps Keycloak from loading the endpoint at all. It is a build-time option. Combine it with `rtt-enabled=false`, otherwise every login gets the RTT sentinel.

# Data protection and retention
IP addresses, ASN, country and User-Agent strings can be personal data. Processing them must be covered by your records of processing and your retention policy. The data serves to assess login risk.

| Table | Personal data | Stored as |
|---|---|---|
| `RBA_LOGIN_HISTORY` | User ID, time, IP address, country, ASN, User-Agent string, browser, OS, device type, RTT | Plaintext |
| `RBA_LOGIN_FAILURE` | User ID, time, IP address | Plaintext |
| `RBA_STAT_NODE`, `RBA_STAT_PARENT` | Feature values with counts, no user ID | Plaintext. The User-Agent string as unsalted SHA-256, which is not pseudonymisation |
| `RBA_STAT_GLOBAL` | Counts per realm | No personal data |

> [!WARNING]
> Feature values are stored in plaintext. Anyone with read access to these tables sees the login context of every user. Restrict database access accordingly.

Keycloak itself stores the client IP of each login in its event table when Save events is on. What this extension adds is a per-user profile of login contexts over a long window.

- **Retention.** History and failure rows older than `retention-days` are deleted by a scheduled job. The default `lookback-days` of 1780 days (about five years) is not a recommendation. It is the period of login behaviour you keep. Set it to what you can justify.
- **Deletion.** Deleting a realm deletes its rows from all five tables. Deleting a user in Keycloak deletes their history and failure rows in the same transaction. The aggregates drop the user's contribution at the next rebuild. Not verified: users removed from an external user store (LDAP, user federation) without being deleted through Keycloak.
- **Logs.** `INFO`, `WARN` and `ERROR` lines contain realm and user IDs. Their retention is your decision, and deleting a user (Art. 17 GDPR) does not reach log files. `DEBUG` writes IP addresses and User-Agent strings to the log and is not for production. If a history insert fails, the database driver logs the full statement, IP and User-Agent included, at `ERROR`.
- **Pseudonymisation is not implemented.** When it is added, it will need a per-realm secret that the operator creates before switching it on, and rotating that secret will invalidate the existing history. Pseudonymised data remain personal data (Art. 4(5) GDPR).

# Development
Requires JDK 21.

```shell
cd rba-provider
./mvnw verify
```

`verify` runs the unit tests, the persistence tests against H2 and a boundary test that keeps the scoring core (`de.jlu.rba.model`) free of Keycloak dependencies. CI runs the same command on every push and pull request, once per Keycloak version ([Compatibility](#compatibility)).

The core computes features, statistics and scores without Keycloak. Adapters connect it to the authenticator, the event listener, the JPA provider and the RTT endpoint. Details in [ARCHITECTURE.md](docs/ARCHITECTURE.md).

# Citation and acknowledgements
To cite this extension, use **Cite this repository** on the repository page. The citation data is in [CITATION.cff](CITATION.cff).

[1] Stephan Wiefling, Paul René Jørgensen, Sigurd Thunem, Luigi Lo Iacono: *Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online Service.* ACM Transactions on Privacy and Security 26(1), Article 6, 2022. https://doi.org/10.1145/3546069

[2] Stephan Wiefling, Luigi Lo Iacono, Markus Dürmuth: *Is This Really You? An Empirical Study on Risk-Based Authentication Applied in the Wild.* ICT Systems Security and Privacy Protection (IFIP SEC 2019), pp. 134–148. https://doi.org/10.1007/978-3-030-22312-0_10

[3] David Mandell Freeman, Sakshi Jain, Markus Dürmuth, Battista Biggio, Giorgio Giacinto: *Who Are You? A Statistical Approach to Measuring User Authenticity.* NDSS 2016. https://doi.org/10.14722/ndss.2016.23240

[4] Daniel Rotter, Tim Schwabe, Markus Dürmuth: *That's not you! Applying Neural Networks to Risk-Based Authentication to Detect Suspicious Logins.* AISec '25, pp. 100–110. https://doi.org/10.1145/3733799.3762970

# License
Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 Yannik Glatthaar. Developed as part of a master's thesis at Justus Liebig University Giessen ([NOTICE](NOTICE)).

- **Bundled libraries:** the JAR contains uap-java with the uap-core patterns, SnakeYAML, Apache Commons Collections, Jackson and the MaxMind GeoIP2 API, relocated. Each is under its own licence.
- **GeoLite data:** not included. Attribution in [GeoIP Databases](#geoip-databases).
- **FNN weights:** `fnn-rba-rotter-2025` is not covered by the Apache License. It is redistributed with the permission of Daniel Rotter [4]. Read [Limits of the bundled FNN model](#limits-of-the-bundled-fnn-model) before enabling it.
- **Test data:** `rba-provider/src/test/resources/GeoLite2-Country-Test.mmdb` and `GeoLite2-ASN-Test.mmdb` are taken unchanged from [MaxMind-DB](https://github.com/maxmind/MaxMind-DB) (`test-data`), Copyright (c) 2013–2026 MaxMind, Inc., licensed under the Apache License 2.0 or the MIT License. They contain fictitious data for tests only, are not GeoLite databases and are not part of the JAR.
