package de.jlu.rba.persistence;

import java.time.Duration;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;

import de.jlu.rba.events.RbaModelEventListener;

public class RbaJpaEntityProviderFactory implements JpaEntityProviderFactory {

    static final Logger logger = Logger.getLogger(RbaJpaEntityProviderFactory.class);
    static final String ID = "rba-entity-provider";

    private static final String REBUILD_TASK_NAME = "rba-stat-rebuild";
    private static final int DEFAULT_LOOKBACK_DAYS = 1780;
    private static final int DEFAULT_REBUILD_INTERVAL_MINUTES = 24 * 60;

    private static final String RETENTION_TASK_NAME = "rba-history-retention";
    private static final int DEFAULT_RETENTION_MARGIN_DAYS = 1;
    private static final int DEFAULT_RETENTION_INTERVAL_MINUTES = 30 * 24 * 60;

    private static final int MIN_REBUILD_INTERVAL_MINUTES = 3;

    private int lookbackDays;
    private long rebuildIntervalMs;

    private int retentionDays;
    private long retentionIntervalMs;

    @Override
    public JpaEntityProvider create(KeycloakSession session) {
        return new RbaJpaEntityProvider();
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void init(Scope config) {
        lookbackDays = config.getInt("lookback-days", DEFAULT_LOOKBACK_DAYS);
        if (lookbackDays <= 0) {
            throw new IllegalStateException("RBA: lookback-days must be positive, got " + lookbackDays);
        }

        int rebuildIntervalMinutes = config.getInt("rebuild-interval-minutes", DEFAULT_REBUILD_INTERVAL_MINUTES);
        if (rebuildIntervalMinutes <= 0) {
            throw new IllegalStateException(
                    "RBA: rebuild-interval-minutes must be positive got " + rebuildIntervalMinutes);
        }
        rebuildIntervalMs = Duration.ofMinutes(rebuildIntervalMinutes).toMillis();

        long windowMs = Duration.ofDays(lookbackDays).toMillis();

        if (rebuildIntervalMs > windowMs / 10) {
            logger.warnf("RBA: rebuild interval (%d min) is large relative to the statistics window (%d days). Aggregates will be noticeably stale.", rebuildIntervalMinutes, lookbackDays);
        } else if (rebuildIntervalMinutes < MIN_REBUILD_INTERVAL_MINUTES) {
            logger.warnf("RBA: rebuild interval (%d min) is very small. Frequent rebuilds may cause database churn.", rebuildIntervalMinutes);
        }

        int defaultRetentionDays = calculateDefaultRetentionDays(lookbackDays, rebuildIntervalMs);
        retentionDays = config.getInt("retention-days", defaultRetentionDays);
        if (retentionDays <= 0) {
            throw new IllegalStateException("RBA: retention-days must be positive, got " + retentionDays);
        }

        int retentionIntervalMinutes = config.getInt("retention-interval-minutes", DEFAULT_RETENTION_INTERVAL_MINUTES);
        if (retentionIntervalMinutes <= 0) {
            throw new IllegalStateException(
                    "RBA: retention-interval-minutes must be positive, got " + retentionIntervalMinutes);
        }

        retentionIntervalMs = Duration.ofMinutes(retentionIntervalMinutes).toMillis();

        long requiredRetentionMs = Duration.ofDays(lookbackDays).toMillis() + rebuildIntervalMs;
        if (Duration.ofDays(retentionDays).toMillis() < requiredRetentionMs) {
            throw new IllegalStateException(
                    "RBA: retention-days (" + retentionDays + ") must be at least lookback-days (" + lookbackDays
                            + ") plus the rebuild interval (" + rebuildIntervalMinutes + " minutes).");
        }

        logger.infof("RBA configutation: statistics window=%d days, rebuild every=%d minutes; retention=%d days, retention cleanup every=%d minutes.", lookbackDays, rebuildIntervalMinutes, retentionDays, retentionIntervalMinutes);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {

        factory.register(new RbaModelEventListener());

        KeycloakModelUtils.runJobInTransaction(factory, session -> {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            timer.schedule(
                    new ClusterAwareScheduledTaskRunner(factory, new StatRebuildTask(lookbackDays, rebuildIntervalMs), rebuildIntervalMs),
                    rebuildIntervalMs, REBUILD_TASK_NAME);
        });

        Thread startup = new Thread(
                new ClusterAwareScheduledTaskRunner(factory, new StatRebuildTask(lookbackDays, rebuildIntervalMs), rebuildIntervalMs),
                "rba-stat-rebuild-startup");
        startup.setDaemon(true);
        startup.start();

        KeycloakModelUtils.runJobInTransaction(factory, session -> {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            timer.schedule(new ClusterAwareScheduledTaskRunner(factory, new HistoryRetentionTask(retentionDays),
                    retentionIntervalMs), retentionIntervalMs, RETENTION_TASK_NAME);
        });
        Thread retentionStartup = new Thread (new ClusterAwareScheduledTaskRunner(factory, new HistoryRetentionTask(retentionDays), retentionIntervalMs), "rba-history-retention-startup");
        retentionStartup.setDaemon(true);
        retentionStartup.start();
    }

    @Override
    public void close() {
    }

    private static int calculateDefaultRetentionDays(int lookbackDays, long rebuildIntervalMs) {
        long rebuildIntervalDays = Math.max(1L,
                (rebuildIntervalMs + Duration.ofDays(1).toMillis() - 1) / Duration.ofDays(1).toMillis());
        long retentionDays = (long) lookbackDays + rebuildIntervalDays + DEFAULT_RETENTION_MARGIN_DAYS;

        if (retentionDays > Integer.MAX_VALUE) {
            throw new IllegalStateException("RBA: calculated default retention-days exceeds integer range.");
        }

        return (int) retentionDays;
    }
}
