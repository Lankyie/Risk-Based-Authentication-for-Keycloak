package de.jlu.rba.persistence;

import java.time.Duration;

import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.ScheduledTask;

import jakarta.persistence.EntityManager;

public class HistoryRetentionTask implements ScheduledTask {

    private static final Logger logger = Logger.getLogger(HistoryRetentionTask.class);

    private static final int DEFAULT_BATCH_SIZE = 1000;
    private static final int DEFAULT_MAX_BATCHES_PER_RUN = 1000;

    private final int retentionDays;
    private final int batchSize;
    private final int maxBatchesPerRun;

    public HistoryRetentionTask(int retentionDays) {
        this(retentionDays, DEFAULT_BATCH_SIZE, DEFAULT_MAX_BATCHES_PER_RUN);
    }

    public HistoryRetentionTask(int retentionDays, int batchSize, int maxBatchesPerRun) {
        if (retentionDays <= 0) {
            throw new IllegalArgumentException("retention-days must be greater than 0.");
        }
        if (batchSize <= 0 || batchSize > 1000) {
            throw new IllegalArgumentException(
                    "batch-size must be between 1 and 1000 to comply with SQL IN clause limits.");
        }
        if (maxBatchesPerRun <= 0) {
            throw new IllegalArgumentException("max-batches-per-run must be greater than 0.");
        }
        this.retentionDays = retentionDays;
        this.batchSize = batchSize;
        this.maxBatchesPerRun = maxBatchesPerRun;
    }

    @Override
    public void run(KeycloakSession session) {
        long cutoffTs = Time.currentTimeMillis() - Duration.ofDays(retentionDays).toMillis();
        logger.infof("RBA History starting HistoryRetentionTask (Retention: %d days, Cutoff TS: %d)", retentionDays,
                cutoffTs);

        for (RealmModel realm : session.realms().getRealmsStream().toList()) {
            cleanRealmHistoryInTransactions(session, realm.getId(), cutoffTs);
        }
    }

    private void cleanRealmHistoryInTransactions(KeycloakSession session, String realmId, long cutoffTs) {
        int batchCount = 0;
        int totalDeleted = 0;

        KeycloakSessionFactory sessionFactory = session.getKeycloakSessionFactory();

        int deletedHistory;
        int deletedFailures;

        do {
            deletedHistory = KeycloakModelUtils.runJobInTransactionWithResult(sessionFactory, innerSession -> {
                EntityManager em = innerSession.getProvider(JpaConnectionProvider.class).getEntityManager();
                return new RbaDataCleaner(em).deleteExpiredHistory(realmId, cutoffTs, batchSize);
            });

            deletedFailures = KeycloakModelUtils.runJobInTransactionWithResult(sessionFactory, innerSession -> {
                EntityManager em = innerSession.getProvider(JpaConnectionProvider.class).getEntityManager();
                return new RbaDataCleaner(em).deleteExpiredFailures(realmId, cutoffTs, batchSize);
            });

            totalDeleted += deletedHistory;
            totalDeleted += deletedFailures;
            batchCount++;

            if (deletedHistory < batchSize && deletedFailures < batchSize) {
                break;
            }

            if (batchCount >= maxBatchesPerRun) {
                logger.warnf(
                        "RBA History retention reached batch limit for realm %s: %d batches, %d rows deleted. Expired history may remain.",
                        realmId, batchCount, totalDeleted);
                return;
            }
        } while (true);

        if (totalDeleted > 0) {
            logger.infof("RBA History retention completed for realm %s: deleted %d entries in %d batches.", realmId,
                    totalDeleted, batchCount);
        }
    }
}