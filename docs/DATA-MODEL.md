# Data model

This page describes what the extension stores, how a login reads it, how the statistics are rebuilt, how the data grow and how they are deleted. The configuration keys are listed in the README under [Statistics and retention](../README.md#statistics-and-retention). The features themselves are described in [FEATURES.md](FEATURES.md), and the way the engines use the counts in [ENGINES.md](ENGINES.md).

## Tables

The extension adds five tables to Keycloak's database. Keycloak creates them at startup with Liquibase from `META-INF/rba-changelog.xml`, the same way it creates its own schema. The applied changesets are recorded in a separate changelog table, `databasechangelog_rba_entity`.

The tables have no foreign keys to Keycloak's tables. `REALM_ID` and `USER_ID` hold Keycloak's IDs as `VARCHAR(36)`. Because there is no cascade, the extension deletes its own rows when a realm or a user is removed ([Retention and deletion](#retention-and-deletion)). All timestamps are epoch milliseconds in `BIGINT` columns.

| Table | Content | Primary key | Further indexes |
|---|---|---|---|
| `RBA_LOGIN_HISTORY` | one row per completed login | `ID` (random UUID) | `(REALM_ID, USER_ID, TS DESC)`, `(REALM_ID, TS)` |
| `RBA_LOGIN_FAILURE` | one row per failed login of a known user | `ID` (random UUID) | `(REALM_ID, USER_ID, TS DESC)`, `(REALM_ID, TS)` |
| `RBA_STAT_NODE` | how often a value occurs, alone or together with a parent value | `(REALM_ID, PARENT_FEATURE, PARENT_VALUE, CHILD_FEATURE, CHILD_VALUE)` | — |
| `RBA_STAT_PARENT` | how many distinct values occur below a value | `(REALM_ID, PARENT_FEATURE, PARENT_VALUE, CHILD_FEATURE)` | — |
| `RBA_STAT_GLOBAL` | totals and statistics window per realm | `REALM_ID` | — |

The extension accesses the tables at five points:

| Table | Login path | Event path | Rebuild | Retention | Realm or user removal |
|---|---|---|---|---|---|
| `RBA_LOGIN_HISTORY` | reads | writes | reads | deletes | deletes |
| `RBA_LOGIN_FAILURE` | — | writes | — | deletes | deletes |
| `RBA_STAT_NODE`, `RBA_STAT_PARENT`, `RBA_STAT_GLOBAL` | reads | — | replaces | — | deletes (realm only) |

The login path only reads. It writes none of the five tables, so a login adds no write load to the extension's tables while the user waits ([ARCHITECTURE.md](ARCHITECTURE.md#32-login-path)). `RBA_LOGIN_FAILURE` is written and deleted, but no engine reads it in the current implementation.

## History

`RBA_LOGIN_HISTORY` holds one row per login that completed the whole flow, including a passed second factor. The event listener `rba-history-writer` writes the row in its own transaction after Keycloak has published the `LOGIN` event ([ARCHITECTURE.md](ARCHITECTURE.md#33-event-path)). No row is written for:

- a rejected login (`REJECT`),
- a login that was not scored because a feature source failed,
- a login that failed at the second factor,
- a login continued through SSO, which never reaches the risk step.

Each row holds `ID`, `REALM_ID`, `USER_ID` and `TS`, one column per feature as listed in the [feature catalogue](FEATURES.md#feature-catalogue), and two further columns. `UA_STRING_H` holds the SHA-256 of the User-Agent string, which is its key in the statistics. `RTT_RAW` holds the measured round-trip time. It is stored but not used for scoring. Every feature column defaults to the sentinel [`__unresolved__`](FEATURES.md#the-sentinel-__unresolved__).

### Statistics window and retention

Two settings bound the history, and they have different roles:

- **`lookback-days` is the statistics window.** Only rows inside it count, both for the user's history at login and for the realm statistics. It shapes the score.
- **`retention-days` decides when rows are deleted.** It shapes data protection.

Retention must cover the window plus one rebuild interval. With $d_{\text{retention}}$ = `retention-days`, $d_{\text{lookback}}$ = `lookback-days` and $t_{\text{rebuild}}$ = `rebuild-interval-minutes`:

```math
\begin{aligned}
\text{invariant:}\quad & d_{\text{retention}} \geq d_{\text{lookback}} + \frac{t_{\text{rebuild}}}{1440} \\[4pt]
\text{default:}\quad & d_{\text{retention}} = d_{\text{lookback}} + \max\!\left(1,\ \left\lceil \frac{t_{\text{rebuild}}}{1440} \right\rceil\right) + 1 = 1780 + 1 + 1 = 1782
\end{aligned}
```

The reason is the rebuild cycle: The statistics keep the window of their last rebuild until the next one, and a login reads the user's history in exactly that window. Shortly before the next rebuild, the window therefore starts up to one rebuild interval more than `lookback-days` in the past. If retention deleted rows from that range, the user's history would lack logins that the realm statistics still count.

The invariant is checked at startup. If it is violated, the server does not start and logs `RBA: retention-days (…) must be at least lookback-days (…) plus the rebuild interval (… minutes).` To check the values in effect, look for this line at startup (shown with the defaults):

```text
RBA configuration: statistics window=1780 days, rebuild every=120 minutes; retention=1782 days, retention cleanup every=120 minutes.
```

### Rows read per login

`max-history-rows` (default `10000`) caps the number of history rows a login reads. It is a safety valve for pathological users, not the bound of the history; that bound is the window. If a user has more rows in the window, the newest rows are used and a DEBUG line is logged. TOFU and the engines then work with the rows actually loaded.

### Failure rows

`RBA_LOGIN_FAILURE` gets one row per `LOGIN_ERROR` event that names a realm and a user. A row holds the time and the client address, nothing else: no User-Agent and no GeoIP values. The address is stored as Keycloak reports it, without the normalisation applied to the IP feature. The row is written in the transaction of the event, not in its own.

The extension's own errors, `rba_rejected` and `rba_source_unavailable`, are skipped. They follow a correct password and are not guessing attempts. Failure rows live in their own table, so a failed attempt never makes a login context look familiar.

## Aggregates

The realm statistics are counts over the history window. They are organised as a star of 17 edges. An edge counts how often a child value occurs, either across all logins (a marginal edge, whose parent is `__root__`) or together with one value of a parent feature (a conditional edge).

| Kind | Edges |
|---|---|
| Marginal (8) | `__root__` → each of the eight features |
| Conditional below the top features (5) | IP address → country, IP address → ASN, User-Agent string → browser, User-Agent string → OS, User-Agent string → device type |
| Conditional for the unseen mass (4) | country → ASN, OS → browser, device type → OS, device type → browser |

The bundled engines do not use the last four edges as likelihoods. Their distinct counts tell an engine how many distinct values occur below a conditioning value, which determines the weight reserved for values not seen yet ([ENGINES.md](ENGINES.md#likelihoods)).

The three tables hold the edges as follows:

- **`RBA_STAT_NODE`** has one row per edge and value pair, with the count in `CNT`. Marginal rows have `__root__` as `PARENT_FEATURE` and `PARENT_VALUE`.
- **`RBA_STAT_PARENT`** has the number of distinct child values per `(PARENT_FEATURE, PARENT_VALUE, CHILD_FEATURE)` in `DISTINCT_CHILD_CNT`. Its `__root__` rows give the number of distinct values per feature.
- **`RBA_STAT_GLOBAL`** has one row per realm with `NUM_GLOBAL` (history rows in the window), `NUM_USERS` (distinct users in the window), `WINDOW_START` and `WINDOW_END`. The eight columns `NUM_GLOBAL_<FEATURE>` count the rows in which that feature was resolved.

The sentinel is never counted. An edge is skipped for a history row as soon as one of its two values is the sentinel, while the other edges of the same row still count.

Values are stored in plaintext in `VARCHAR(128)` columns. The User-Agent string is represented by its SHA-256 in hexadecimal (64 characters), so every key has a bounded width. The hash is unsalted and therefore not a pseudonym. The aggregates contain no user IDs, but they are derived from personal data and are not anonymous: a value with a count of 1 belongs to a single login.

## How a login reads the statistics

A login costs two database statements, independent of the size of the realm ([ARCHITECTURE.md](ARCHITECTURE.md#52-bounded-work-per-login)).

1. **Read set.** From the feature values the risk step derives the aggregate rows it needs: one node key per edge, the keys for the unseen mass of the conditioning values, and the features whose number of distinct values is needed. A key whose value is the sentinel is left out.
2. **Snapshot statement.** One `UNION ALL` of 35 branches loads the read set together with the window:

   | Branches | Reads |
   |---|---|
   | 4 | `NUM_GLOBAL`, `NUM_USERS`, `WINDOW_START`, `WINDOW_END` |
   | 8 | `NUM_GLOBAL_<FEATURE>` |
   | 17 | one node count per edge |
   | 5 | distinct child values below the login's value, one per conditioning feature |
   | 1 | distinct values per feature |

   Each branch reads by primary key or by a prefix of it. A missing row means a count of 0. The number of branches is fixed. A branch whose key was left out of the read set is still sent, with the sentinel as its parameter, and finds no row.
3. **History statement.** It reads the user's rows in `[WINDOW_START, WINDOW_END)`, the window taken from the snapshot. The user's history and the realm statistics therefore describe the same period. Rows come newest first, at most `max-history-rows` + 1. The extra row detects truncation.

A realm without a `RBA_STAT_GLOBAL` row, that is a new realm before its first rebuild, has no window. The history statement is then not run, every user has an empty history, and an empty history always leads to `MFA` ([README: New users](../README.md#new-users-tofu)).

Engines may only read keys from the read set. A read outside it is a programming error. It raises `IllegalStateException`, the outcome is `SCORING_FAILED` and the decision is `MFA`.

## Rebuild

The timer `rba-stat-rebuild` rebuilds the statistics of every realm from its history, every `rebuild-interval-minutes` (default `120`) and once at startup. In a cluster it runs on one node per interval ([ARCHITECTURE.md](ARCHITECTURE.md#4-cluster)). A login becomes part of the statistics only with the next rebuild.

For each realm the rebuild does the following:

1. **Freshness check.** If `WINDOW_END` is younger than half the interval, the realm is skipped. This catches the startup run on every node and a second node in the same interval.
2. **Replacement in one transaction.** The realm's rows in the three aggregate tables are deleted. Then the 17 node sets, the parent rollup and the global row are inserted, each with `INSERT … SELECT … GROUP BY` over the history window `[now − lookback-days, now)`. The parent rollup is computed from the new node rows.
3. **Failure.** The transaction is rolled back and the realm keeps its previous statistics. The ERROR `RBA Statistics rebuild failed for realm …, continuing` is logged, and the next realm is rebuilt.

On PostgreSQL, logins read the last committed statistics while a rebuild runs and do not wait for it. In the measurement below, the history query was not slower during a rebuild (p99 0.134 ms, against 0.191 ms at rest, one client).

**Vacuum on PostgreSQL.** If at least one realm was rebuilt, the task runs `VACUUM (ANALYZE)` on the three aggregate tables. The vacuum runs in its own thread. The task waits for it at most 5 s and otherwise continues with the WARN `RBA Statistics Vacuum (ANALYZE) did not finish within 5000 ms, continuing without waiting.` Every rebuild turns all aggregate rows of a realm into dead rows, and autovacuum runs too rarely to keep up when rebuilds follow each other quickly. The per-table autovacuum settings in the changelog had no measurable effect. With the vacuum, no dead rows remain. The tables stay at about twice their useful size, because clear and refill needs room for two generations. The vacuum adds about 9 % to the rebuild time. On other databases the step is skipped.

**Measured duration.** The rebuild statements were run directly in SQL on synthetic data, three runs each (code state `9482bd1`, PostgreSQL 16.13 with stock settings, 2026-09-12):

| History rows | Duration |
|---|---|
| 91 534 | 1.6 to 2.7 s |
| 3 302 840 | 29 to 37 s |

At 3.3 million rows the most expensive single statements were the parent rollup (6.5 s), the IP address marginal (5.4 s) and the two edges below the IP address (about 5 s each).

To check that the statistics are current, compare `WINDOW_END` with the rebuild interval. On PostgreSQL:

```sql
SELECT REALM_ID,
       to_timestamp(WINDOW_START / 1000) AS window_start,
       to_timestamp(WINDOW_END / 1000)   AS window_end,
       NUM_GLOBAL,
       NUM_USERS
FROM RBA_STAT_GLOBAL;
```

A realm without a row has not been rebuilt yet. A `window_end` older than one interval points to failed or skipped rebuilds. Look for the ERROR line above.

## Growth and sizing

The history is by far the largest table. Its row count grows with the number of logins per day times `retention-days`. With synthetic data, table and indexes took about 0.6 kB per row:

| History rows | Table and indexes |
|---|---|
| 91 534 | 53 MB |
| 2 702 840 | 1 562 MB |

The failure table grows with the number of failed logins and is bounded by the same retention.

The aggregates grow with the number of distinct values, not with the number of logins. IP addresses and User-Agent strings dominate, because each new distinct value adds rows in several edges and in the parent table.

The history statement reads through the index `(REALM_ID, USER_ID, TS DESC)`. Its cost grows with the user's rows in the window, not with the size of the table.

## Retention and deletion

**Retention.** The timer `rba-history-retention` runs every `retention-interval-minutes` (default `120`) and once at startup, on one node per interval. It deletes history and failure rows whose `TS` is older than `now − retention-days`.

- It works realm by realm, in batches of up to 1000 history rows and 1000 failure rows, alternately. Each batch is deleted in its own transaction, so no transaction spans more than one batch.
- It deletes at most 1000 batches per realm and run. If more expired rows remain, it logs the WARN `RBA History retention reached batch limit for realm …: … batches, … rows deleted. Expired history may remain.` The rest is deleted in the next run.
- Each run logs `RBA History starting HistoryRetentionTask (Retention: … days, Cutoff TS: …)` at INFO, and each realm with deleted rows `RBA History retention completed for realm …: deleted … entries in … batches.`
- If a batch fails, the run ends. The remaining realms follow in the next run ([ARCHITECTURE.md](ARCHITECTURE.md#35-background-tasks)).

**Removal of a realm.** Its rows are deleted from all five tables, in the same transaction as the realm.

**Removal of a user.** Their history and failure rows are deleted in the same transaction as the user. The aggregates contain no user ID. The user's contribution disappears with the next rebuild, which recomputes the counts from the remaining history.

**Not covered by the extension:**

- log files ([Personal data](#personal-data)),
- database backups,
- users who disappear from an external user store without being deleted through Keycloak (not verified).

## Personal data

IP addresses, ASN, country and User-Agent strings can be personal data. They are stored to assess login risk.

| Table | Personal data |
|---|---|
| `RBA_LOGIN_HISTORY` | User ID, time, IP address, country, ASN, User-Agent string, browser, OS, device type, RTT |
| `RBA_LOGIN_FAILURE` | User ID, time, IP address |
| `RBA_STAT_NODE`, `RBA_STAT_PARENT` | Feature values with counts, no user ID. The User-Agent string as unsalted SHA-256, which is not pseudonymisation |
| `RBA_STAT_GLOBAL` | None, counts per realm |

Feature values are stored in plaintext. Anyone with read access to these tables sees the login context of every user. Pseudonymisation is not implemented. Pseudonymised data would remain personal data (Art. 4(5) GDPR).

**Log files.** `INFO`, `WARN` and `ERROR` lines contain realm and user IDs. `DEBUG` lines also contain IP addresses and User-Agent strings and are not meant for production. If a history insert fails, the database driver logs the full statement, IP address and User-Agent included, at `ERROR`. The operator decides how long log files are kept. Deleting a user (Art. 17 GDPR) does not reach them.

## Supported databases

Only PostgreSQL 16 is tested end to end. The automated persistence tests run on H2. Other databases are untested ([README: Compatibility](../README.md#compatibility)).

- The tables are created through Liquibase. The snapshot statement and the retention deletes go through Hibernate. Both adapt to the database.
- The history statement, the rebuild and the removal of realm and user data are native SQL in standard syntax. They have run on PostgreSQL and H2 only.
- The vacuum step and the per-table autovacuum settings apply to PostgreSQL only. Other databases skip them.
