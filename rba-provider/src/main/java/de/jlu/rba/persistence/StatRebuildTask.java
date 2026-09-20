package de.jlu.rba.persistence;

import java.lang.Thread.State;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.connections.jpa.JpaConnectionProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.ScheduledTask;

import jakarta.persistence.EntityManager;

public class StatRebuildTask implements ScheduledTask {

    private static final Logger logger = Logger.getLogger(StatRebuildTask.class);

    private final int lookbackDays;
    private final long freshnessThresholdMs;

    private static final long VACUUM_JOIN_TIMEOUT_MS = 5_000;

    public StatRebuildTask(int lookbackDays, long rebuildIntervalMs) {
        if (lookbackDays <= 0) {
            throw new IllegalArgumentException("LookbackDays must be positive.");
        }
        if (rebuildIntervalMs <= 0) {
            throw new IllegalArgumentException("RebuildIntervalMs must be positive");
        }
        this.lookbackDays = lookbackDays;
        this.freshnessThresholdMs = rebuildIntervalMs / 2;
    }

    @Override
    public void run(KeycloakSession session) {
        long now = Time.currentTimeMillis();
        long windowStartMs = now - Duration.ofDays(lookbackDays).toMillis();

        Instant windowEnd = Instant.ofEpochMilli(now);
        Instant windowStart = Instant.ofEpochMilli(windowStartMs);

        List<String> realmIds = session.realms().getRealmsStream()
                .map(RealmModel::getId)
                .toList();

        boolean rebuiltAnyRealm = false;

        for (String realmId : realmIds) {
            Optional<Long> windowEndOpt = readWindowEnd(session, realmId);
            if (windowEndOpt.isPresent()) {
                long lastWindowEnd = windowEndOpt.get();
                long age = now - lastWindowEnd;

                if (age < freshnessThresholdMs) {
                    logger.debugf(
                            "Skipping RBA statistics rebuild for realm %s: aggregate is fresh (age: %d ms, threshold: %d ms).",
                            realmId, age, freshnessThresholdMs);
                    continue;
                }
            }

            try {
                KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), s -> {
                    long start = System.currentTimeMillis();
                    new StatRebuilder(s.getProvider(JpaConnectionProvider.class).getEntityManager(), windowStart,
                            windowEnd).rebuild(realmId);
                    logger.debugf("RBA statistics rebuilt for realm %s in %d ms.", realmId,
                            System.currentTimeMillis() - start);
                });

                rebuiltAnyRealm = true;

            } catch (RuntimeException e) {
                logger.errorf(e, "RBA statistics rebuild failed for realm %s, continuing", realmId);
            }
        }

        if (rebuiltAnyRealm) {
            vacuumStatisticsTables(session.getKeycloakSessionFactory());
        }
    }

    private Optional<Long> readWindowEnd(KeycloakSession session, String realmId) {
        try {
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            @SuppressWarnings("unchecked")
            List<?> results = em.createNativeQuery("SELECT WINDOW_END FROM RBA_STAT_GLOBAL WHERE REALM_ID = :realmId")
                    .setParameter("realmId", realmId)
                    .getResultList();

            if (results.isEmpty() || results.get(0) == null) {
                return Optional.empty();
            }

            Number val = (Number) results.get(0);
            return Optional.of(val.longValue());
        } catch (Exception e) {
            logger.warnf(e, "could not read WINDOW_END for realm %s", realmId);
        }
        return Optional.empty();
    }

    private void vacuumStatisticsTables(KeycloakSessionFactory sessionFactory) {
        Thread vacuumThread = new Thread(() -> executeVacuum(sessionFactory), "rba-statistics-vacuum");

        vacuumThread.setDaemon(true);
        vacuumThread.start();

        try {
            vacuumThread.join(VACUUM_JOIN_TIMEOUT_MS);
            if (vacuumThread.isAlive()) {
                logger.warnf("RBA statistics Vacuum (ANALYZE) did not finisch within %d ms, continuing without waiting.", VACUUM_JOIN_TIMEOUT_MS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            logger.warn("RBA statistics Vacuum (ANALYZE) interrupted.", e);
        }
    }

    private void executeVacuum(KeycloakSessionFactory sessionFactory) {
        JpaConnectionProviderFactory factory = (JpaConnectionProviderFactory) sessionFactory.getProviderFactory(JpaConnectionProvider.class);

        try (Connection connection = factory.getConnection()) {
            DatabaseMetaData metadata = connection.getMetaData();
            String databaseProduct = metadata.getDatabaseProductName();

            if (!"PostgreSQL".equalsIgnoreCase(databaseProduct)) {
                logger.debugf("Skipping RBA statistics Vacuum: unsupported database product %s", databaseProduct);
                return;
            }

            connection.setAutoCommit(true);

            try (Statement statement = connection.createStatement()) {
                long start = System.currentTimeMillis();

                statement.execute("VACUUM (ANALYZE) RBA_STAT_NODE, RBA_STAT_PARENT, RBA_STAT_GLOBAL");

                logger.debugf("RBA Statistics Vacuum (ANALYZE) completed in %d ms", System.currentTimeMillis() - start);
            }

        } catch (SQLException e) {
            logger.warn("RBA statistics Vacuum (ANALYZE) failed, continuing without vacuum", e);
        }
    }
}
