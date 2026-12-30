# Architecture

This page describes how the extension works inside Keycloak. It covers which parts run when, which data they read and write, and how they behave on failure and in a cluster. Configuration keys are listed in the [README](../README.md#configuration), feature extraction is described in [FEATURES.md](FEATURES.md), the scoring models in [ENGINES.md](ENGINES.md) and the tables in [DATA-MODEL.md](DATA-MODEL.md).

## 1. Overview

The extension is a single provider JAR that runs inside Keycloak. It needs no separate service. Besides Keycloak's database it uses one external input: the GeoLite2 Country and ASN databases, mounted as local files and kept current by the operator with `geoipupdate`. **The extension makes no network calls of its own. At login time everything is resolved from memory and from Keycloak's database.**

It hooks into six Keycloak mechanisms: the browser flow, the event system, the timer, the single-use store, a realm resource and JPA with Liquibase. The providers are listed in [§2.2](#22-keycloak-integration).

The diagram shows the complete process. Labels in monospace are configuration keys that shape it.

![Login process: risk step, decisions, event path and background tasks](images/login-process.drawio.svg)

A login passes the risk step after the password form. The step resolves the features of the request, loads the realm statistics and the user's history, and decides between `ALLOW`, `MFA` and `REJECT`. It writes nothing to the extension's tables. After the flow has completed, the event listener stores the login as a history row. Timers rebuild the statistics from the history, delete expired rows and reload the GeoIP files. The following sections describe each path in detail.

## 2. Building blocks

### 2.1 Components

The code is split into adapters and a Keycloak-free core. The adapters use Keycloak's interfaces and translate between Keycloak and the core. The core, package `de.jlu.rba.model`, holds the feature model, the statistics model, the engines, the decision logic and the failure gate. It has no dependency on Keycloak, and `ModelPackageBoundaryTest` fails the build if a core class imports `org.keycloak`. As a result the engines run without a server, in unit tests and in evaluation tooling, and the production path contains no test hooks.

The column *Active in* names the phases described in section 3: [startup](#31-startup), the [login path](#32-login-path), the [event path](#33-event-path), the [background tasks](#35-background-tasks) and [realm and user removal](#36-realm-and-user-removal).

| Package | Responsibility | Active in |
|---|---|---|
| `authentication` | risk step, MFA condition, reading IP and User-Agent from the request, error codes | startup, login path |
| `rtt` | RTT preparation step, RTT endpoint, nonce chain, rate limiter, redemption of the final nonce | startup, login path |
| `geoip` | GeoLite2 readers, lookup, reload | startup, login path, background |
| `useragent` | sanitising and parsing the User-Agent (uap-java), browser, OS, device type | startup, login path |
| `events` | history writer, realm and user removal, scheduling of rebuild and retention | startup, event path, removal |
| `persistence` | entities, snapshot and history readers, writers, rebuild, retention, deletion | startup, login path (read only), event path, background, removal |
| `model.feature` | feature catalogue, feature values, sentinel, IP normalisation, RTT buckets | startup, login path, event path, background |
| `model.stats` | aggregate hierarchy, read set, snapshot, user history | login path, background |
| `model.engine` | SIMPLE, EXTEND, FNN, likelihood estimation, FNN model loader | startup, login path |
| `model.decision` | thresholds, decision, outcome, TOFU policy | startup, login path |
| `model.source` | gate for systemic failures | login path |

On the login path the core types work together as follows. The risk step builds a `LoginContext` from the feature sources. Failures of a source go to the `ScoringGate` instead. From the feature values it derives a `ReadSet`, the aggregate keys this login needs, and loads them as a `GlobalStats` snapshot. The snapshot also fixes the time window from which the `UserHistory` is read. The `TofuPolicy` decides from the user's row count whether the configured `ScoringModel` scores the login or the TOFU mode applies. A `ScoringModel` pairs an engine (SIMPLE, EXTEND or FNN) with its thresholds. [§3.2](#32-login-path) shows the order of these steps.

All engines implement `RiskEngine`. An engine returns a score in [0,1], reads only keys of the read set and changes none of its inputs. It throws `IllegalStateException` when the statistics are inconsistent. A new engine implements this interface and is registered in `RbaAuthenticatorFactory`.

Classes below this level are documented in Javadoc.

### 2.2 Keycloak integration

| SPI | Provider ID | Shown in the Admin Console as | Role |
|---|---|---|---|
| Authenticator | `rba-authenticator` | Risk-based Authentication | scores the login and decides |
| Conditional authenticator | `rba-mfa-condition` | Condition - RBA requires MFA | matches when the decision is `MFA` |
| Authenticator | `rba-rtt-prepare` | RBA RTT Prepare | adds the RTT script to the login page |
| Event listener | `rba-history-writer` | event listener of the realm | stores history and failure rows |
| JPA entity provider | `rba-entity-provider` | — | registers the tables and the changelog, schedules rebuild and retention, handles realm and user removal |
| Realm resource | `rba-rtt` | — | RTT endpoint at `/realms/{realm}/rba-rtt/` |

The factories are registered in `META-INF/services`. The JAR also ships the script `js/rba-rtt.js` as a theme resource and a login theme `rba-rtt`. All configuration is server-wide ([§5.5](#55-configuration)).

## 3. Runtime view

### 3.1 Startup

Keycloak calls `init` on every provider factory and then `postInit`. During startup Liquibase applies the extension's changelog. Once the database is migrated, Keycloak publishes a `PostMigrationEvent`.

- **`rba-authenticator`, `init`.** Reads and validates its server-wide configuration and builds the long-lived components: the User-Agent parser, the GeoIP readers with both files loaded into memory, the configured engine and a SIMPLE engine for the TOFU phase. With `rba-model=FNN` it loads and checks the bundled FNN model and logs a warning. It also warns when `rtt-enabled=true` meets an engine that does not use RTT. It logs one line `RBA initialized: …` with the version and the effective configuration.
- **`rba-authenticator`, `postInit`.** Registers `rba-geoip-reload` on the node's timer and runs it once.
- **`rba-entity-provider`, `init`.** Reads and validates the statistics window, the intervals and the retention period. Logs `RBA configuration: …`.
- **`rba-entity-provider`, `postInit`.** Registers a listener for Keycloak's model events.
- **`PostMigrationEvent`.** The listener runs the statistics rebuild and the retention once. It then schedules `rba-stat-rebuild` and `rba-history-retention` and logs `RBA Stats / History scheduled statistics rebuild every … ms and history retention every … ms.`

The RTT preparation step and the RTT endpoint read `rtt-enabled` from the scope of `rba-authenticator`. If the key is set in their own scope, it is ignored with a WARN.

An invalid configuration value, a User-Agent parser that cannot be built and, with `rba-model=FNN`, a corrupt bundled FNN model stop Keycloak from starting, because only a restart repairs them. Missing or unreadable GeoIP files do not stop it. Every login is then escalated until the reload finds the files. 

### 3.2 Login path

The risk step runs synchronously in the browser flow, after the password form.

![Login path: messages between browser, browser flow, risk step, feature sources, database, scoring model, MFA condition and event listener, with the branches for a failed source, TOFU, rejection and the second factor](images/login-sequence.drawio.svg)

1. **Realm checks.** Once per realm and node, the step logs a WARN if `rba-history-writer` is not among the realm's event listeners, and an INFO if the realm does not save events.
2. **Feature resolution.** The step normalises the client IP, analyses the User-Agent and looks up country and ASN. With `rtt-enabled=true` it also redeems the RTT nonce ([§3.4](#34-rtt-measurement)). A value that cannot be resolved becomes the sentinel `__unresolved__`. A source that fails is recorded in the gate.
3. **Gate.** If a source failed, the login is not scored ([§5.1](#51-failure-handling)).
4. **Statistics.** The step combines the feature values with realm, user and time into a `LoginContext`. It derives the read set and loads the snapshot in one statement. It then loads the user's history inside the snapshot's window in a second statement, newest rows first and at most `max-history-rows`. Before the first rebuild of a realm there is no snapshot, and the history is empty.
5. **TOFU.** A user without rows always gets `MFA`. A user with fewer than `tofu-threshold` rows is handled by `tofu-mode`. All others are scored by the engine set in `rba-model`.
6. **Scoring.** The engine returns a score in [0,1], and the thresholds map it to a decision. If the statistics are inconsistent or the engine fails, the outcome is `SCORING_FAILED` and the decision is `MFA`.
7. **Result.** The step adds the event details ([§5.6](#56-observability)), stores the decision in the auth note `rba.decision` for the MFA condition and logs the decision.
   - `REJECT`: the login is denied with the event error `rba_rejected`.
   - `ALLOW` and `MFA`: the feature values are stored in the user-session note `rba.features`, and the step succeeds.

**The login path writes none of the extension's tables.** The history row is written by the event path. Keycloak's own event store is written as usual.

**The work per login is bounded.** It consists of two database statements whatever the size of the realm ([§5.2](#52-bounded-work-per-login)).

**A rejection does not count towards Keycloak's brute-force protection.**
- The step ends the flow with `forkWithErrorMessage` and an event error instead of `failure()`.
- The user sees "Invalid username or password.", the same message as after a wrong password.
- A rejection follows a correct password. It is not a guessing attempt, and counting it would let users lock themselves out.
- The residual risk: over many attempts, the absence of a lockout tells an attacker that the password is correct.

**Logins continued through SSO are not scored.** A login with a valid session cookie never reaches the risk step. The step belongs in the forms sub-flow ([README: Authentication Flow Layout](../README.md#authentication-flow-layout)): a **Required** execution at the top level of the flow disables the alternatives there, including the cookie.

### 3.3 Event path

The listener `rba-history-writer` reacts to two event types.

**`LOGIN`** is published after the whole flow has completed, including a passed second factor. The listener then:
1. reads the user-session note `rba.features`
2. decodes it
3. appends one history row in its own transaction
4. removes the note after the commit

Realm and user are taken from the event, the timestamp from the risk step. A login without the note writes nothing, for example an SSO continuation or a flow without the risk step. If the write fails, the listener logs an ERROR. The login is not affected, and the row is missing.

**`LOGIN_ERROR`** with a known realm and user produces one failure row with time and client address. It is written in the event's transaction. Errors of the extension itself (`rba_rejected`, `rba_source_unavailable`) are skipped.

As a result, only logins that completed the whole flow enter the history. A login that fails at the second factor leaves a failure row instead.

### 3.4 RTT measurement

The measurement is optional and runs before the user enters credentials. It requires `rtt-enabled=true` and the RTT preparation step in front of the password form.

1. The preparation step adds `js/rba-rtt.js` to the login page.
2. The script requests `/realms/{realm}/rba-rtt/start` and receives a nonce. It then requests `/realms/{realm}/rba-rtt/{nonce}` repeatedly. Every response carries the next nonce. After five rounds the response carries the header `rba-rtt-final`. Each round times out after 2 s. The hidden form field `rba-rtt-nonce` always holds the latest nonce.
3. Per round, the endpoint removes the state of the nonce from Keycloak's single-use store and stores the state of the next nonce with a lifetime of 120 s. The state holds the send time, the lowest sample so far, the client IP and the round count. A sample is the time between sending a nonce and receiving the request for it. The first round is not sampled, because it includes connection setup.
4. Every round, and the login itself, must come from the IP that started the chain.
5. When the form is submitted, the risk step redeems the final nonce. A chain with at least 3 rounds and a lowest sample of at most 2000 ms yields the measurement. Otherwise the RTT feature becomes the sentinel ([FEATURES.md](FEATURES.md)).

**The measurement uses the server clock only. The client never sends a number, only an opaque nonce of 32 random bytes.**

The endpoint is unauthenticated. It answers `200` with `text/plain` and `Cache-Control: no-store, no-cache`, `410` for any invalid request and `429` when rate-limited. The rate limit applies per IPv4 address or IPv6 /64 and per node: a burst of 24 requests, refilled at 96 per minute, for at most 10 000 tracked addresses. Users behind one NAT share a budget. A `429` leaves the login without a measurement, which raises the score but does not fail the login. If the single-use store fails during redemption, the login is escalated ([§5.1](#51-failure-handling)).

### 3.5 Background tasks

| Timer name | Runs on | Interval | Work | On failure |
|---|---|---|---|---|
| `rba-stat-rebuild` | one node per interval | `rebuild-interval-minutes` | rebuilds the statistics of each realm from its history window, in one transaction per realm. Skips a realm whose statistics are younger than half the interval. On PostgreSQL, runs `VACUUM (ANALYZE)` on the three statistics tables afterwards | the realm keeps its previous statistics, the next realm continues |
| `rba-history-retention` | one node per interval | `retention-interval-minutes` | deletes history and failure rows older than `retention-days`, in batches | the run ends, remaining realms follow in the next run |
| `rba-geoip-reload` | every node | `geoip-reload-interval-minutes` | reloads both GeoLite2 files when a modification time has changed | the previous databases stay in use, ERROR in the log |

Rebuild and retention also run once at startup. The vacuum runs in a separate thread, and the rebuild waits for it at most 5 s. Retention deletes batches of 1000 rows, each in its own transaction, and at most 1000 batches per realm and run. If a realm has more expired rows, a WARN is logged and the rest is deleted in the next run. [DATA-MODEL.md](DATA-MODEL.md) describes the rebuild in detail.


### 3.6 Realm and user removal

When a realm is removed, its rows are deleted from all five tables. When a user is removed, their history and failure rows are deleted in the same transaction as the user. The statistics hold no user ID. The user's contribution disappears with the next rebuild.

## 4. Cluster

| State | Lives in | Shared across nodes |
|---|---|---|
| Server-wide configuration | start parameters of each node | no. **Must be identical on all nodes** |
| GeoIP databases | memory of each node | no. Every node reloads on its own timer |
| User-Agent parser | memory of each node | no |
| RTT nonce state | Keycloak single-use store | yes |
| RTT rate limiter | memory of each node | no. Add a limit at the reverse proxy |
| Note `rba.features` | user session | yes |
| History, statistics | database | yes |
| Rebuild, retention | timer | run on one node per interval. Every node triggers them once at startup, and the rebuild skips realms whose statistics are fresh |
| One-time warnings | memory of each node | no. Each node warns once per realm |

All nodes need the same GeoIP files and the same server-wide configuration.


## 5. Cross-cutting concepts

### 5.1 Failure handling

The extension distinguishes a failed risk source from a single value that cannot be resolved.

| Situation | Outcome | Decision | History row |
|---|---|---|---|
| A risk source is unavailable: the User-Agent analysis throws, the GeoIP databases are not loaded or a lookup fails with an I/O error, the single-use store fails during RTT redemption, the database fails while loading statistics or history | `SOURCE_UNAVAILABLE` | `MFA` if the user has OTP configured, otherwise denied with `rba_source_unavailable` | no |
| The statistics are inconsistent or the engine fails | `SCORING_FAILED` | `MFA` | yes |
| A single value cannot be resolved | `SCORED` | from the score | yes |

Statistics and history are read in a separate transaction that only reads. A database error there rolls back only this transaction, not the transaction of the login, so the login can still be escalated. If the transaction of the login already holds a database connection, the read takes a second connection from the pool while it runs.

A value that cannot be resolved is the sentinel `__unresolved__`. Engines treat it as never seen, and the rebuild leaves it out of the statistics. A failed source never produces substitute values. With every login carrying the same placeholder, that placeholder would become familiar after a few logins and lower the score, which would turn a failure into an open door.

A denial on source failure does not count towards brute-force protection ([§3.2](#32-login-path)).

### 5.2 Bounded work per login

The cost of a login does not grow with the size of the realm.
- **Statistics:** one `UNION ALL` statement with a fixed number of branches (35). Each branch reads the rows for one value of this login by key.
- **History:** one range query on the index `(REALM_ID, USER_ID, TS)`, newest rows first, capped at `max-history-rows`. A user with more rows in the window is scored on the newest ones.
- **GeoIP:** lookups in memory, no I/O per login.
- **Input length:** the User-Agent is cut to 512 characters before parsing. Every value is checked against its column width before it is stored ([FEATURES.md](FEATURES.md)).

### 5.3 Concurrency

Keycloak creates a new risk-step instance per request. It holds references to shared components that are built in `init`. The engine and the thresholds do not change after startup. The GeoIP service is replaced as a whole on reload, through a `volatile` reference. The RTT rate limiter uses one lock per node.

The rebuild replaces the statistics of a realm in one transaction, so a login sees either the old or the new statistics. The history query takes its window from the snapshot. History and statistics therefore always cover the same window, even if a rebuild commits between the two statements.

### 5.4 Multi-realm

Every table and every key contains `REALM_ID`. Statistics, history and TOFU are kept per realm. Rebuild and retention process each realm separately. The configuration is server-wide and applies to all realms alike: every realm uses the same engine, thresholds and TOFU settings.

### 5.5 Configuration

All configuration is server-wide: the engine, the thresholds, rejection on or off, the TOFU mode, threshold and MFA threshold, the statistics window, the rebuild and retention intervals, the retention period, `max-history-rows`, the GeoIP files and their reload interval, and `rtt-enabled`. The values are read once, in the `init` of each factory, and validated. An invalid value stops Keycloak from starting. Each factory logs the effective values in its start line. The keys belong to two scopes, `authenticator/rba-authenticator` and `jpa-entity-provider/rba-entity-provider`.

A change takes effect at the next start of a node. The nodes of a cluster must be started with the same values ([§4](#4-cluster)). The event detail `rba-model` shows which engine computed the score of a login ([§5.6](#56-observability)).

The [README](../README.md#configuration) lists every setting with its default.

### 5.6 Observability

**Event details.** The risk step adds event details to the Keycloak event of its request:

| Detail | Content | Set when |
|---|---|---|
| `rba-outcome` | `SCORED`, `TOFU`, `SOURCE_UNAVAILABLE` or `SCORING_FAILED` | always |
| `rba-decision` | `ALLOW`, `MFA` or `REJECT` | the login was not denied for an unavailable source |
| `rba-model` | engine that computed the score | an engine ran |
| `rba-score` | the score, six decimal places | an engine returned a score |
| `rba-user-rows` | rows of the user that were loaded | the history was loaded |
| `rba-tofu-mode` | TOFU mode | the user has fewer than `tofu-threshold` rows |

The details are stored with the event only if the login finishes in the same request, so for `ALLOW` and for denials. After `MFA`, the OTP page is answered in a second request, and the `LOGIN` event written there does not carry them.

**Decisions by cause.** The pair of outcome and decision separates risk from defects ([README: Logging and events](../README.md#logging-and-events)). A rising MFA rate looks the same for every cause if you only count prompts. Count the `MFA` pairs in the log lines. The stored events give the other decisions. Their rows without an outcome are the logins with an OTP page together with those continued through SSO. On PostgreSQL:

```sql
SELECT d ->> 'rba-outcome' AS outcome, d ->> 'rba-decision' AS decision, count(*)
FROM (SELECT coalesce(details_json_long_value, details_json)::json AS d
      FROM event_entity WHERE type = 'LOGIN' AND realm_id = '<realm-id>') e
GROUP BY 1, 2 ORDER BY 3 DESC;
```

**Log lines.** The decision line `RBA decision: …` is logged at DEBUG for `ALLOW` and at INFO otherwise. A rejection adds a WARN line. With the outcome `SOURCE_UNAVAILABLE` there is no decision line, only the ERROR line of the source. The realm checks from [§3.2](#32-login-path) are logged once per realm and node.

**Log lines during an outage.** A failed statistics load and a failed GeoIP source are logged at most once every five minutes, so that an outage does not write one stack trace per login:

```text
ERROR [de.jlu.rba.authentication.RbaAuthenticator] RBA stats failure [realm=<realm-id>]: failed to load stats or history. Escalating as SOURCE_UNAVAILABLE (suppressed=0)
ERROR [de.jlu.rba.authentication.RbaAuthenticator] RBA stats failure [realm=<realm-id>]: failed to load stats or history. Escalating as SOURCE_UNAVAILABLE (suppressed=2 since 2026-12-19T23:46:38Z)
INFO  [de.jlu.rba.authentication.RbaAuthenticator] RBA stats recovered [realm=<realm-id>]: suppressed=0, last error at 2026-12-19T23:51:45Z
```

- The first failure is logged at once, followed by the exception and its stack trace. Further failures within five minutes are only counted. The first failure after five minutes logs the line again, with the number of failures suppressed since the previous line.
- The first successful attempt afterwards logs the `recovered` line at INFO. A `failure` line without a later `recovered` line means the source is still failing.
- Statistics failures are counted per realm. GeoIP failures are counted once per node, with the reason `GeoIpComponent unavailable since startup` or `GeoIP database lookup execution failed`. The recovery line is `RBA GeoIP recovered: …`. If the files are missing at startup, the startup log also carries `RBA GeoIP failed to initialize GeoIpService. GeoIP lookup will be disabled.`
- The counters are kept in memory on each node. In a cluster every node logs its own lines, and a restart resets them.
- Not throttled: `RBA UserAgent analysis failure`, the RTT store (`RBA RTT store remove failed …`), inconsistent statistics (`RBA Stats failed to load global stats snapshot or user history for realm=…`) and engine errors. Each failing login logs its own line.
- Hibernate logs every failed database statement itself, also without throttling, under the category `org.hibernate.engine.jdbc.spi.SqlExceptionHelper`: a WARN `SQL Error: …, SQLState: …` and an ERROR with the database message. During a database outage, expect these two lines for every login that reaches the risk step. The same category carries Keycloak's own database errors.
