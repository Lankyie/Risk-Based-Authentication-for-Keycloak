package de.jlu.rba.persistence;

import java.time.Duration;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;

import jakarta.persistence.EntityManager;

public class RbaJpaEntityProviderFactory implements JpaEntityProviderFactory {

    static final Logger logger = Logger.getLogger(RbaJpaEntityProviderFactory.class);
    static final String ID = "rba-entity-provider";

    private static final String REBUILD_TASK_NAME = "rba-stat-rebuild";
    private static final int DEFAULT_LOOKBACK_DAYS = 1780;
    private static final int DEFAULT_REBUILD_INTERVAL_MINUTES = 24 * 60;

    private int lookbackDays;
    private long rebuildIntervalMs;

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

        if (rebuildIntervalMs > Duration.ofDays(lookbackDays).toMillis() / 10) {
            logger.warnf("RBA: rebuild interval (%d min) is large relative to the statistics "
                    + "window (%d days); aggregates will be noticeably stale.", rebuildIntervalMinutes, lookbackDays);
        }

        logger.infof("RBA statistics window: %d days, rebuild every %d minutes.", lookbackDays, rebuildIntervalMinutes);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        factory.register(event -> {
            if (event instanceof RealmModel.RealmRemovedEvent removed) {
                KeycloakSession session = removed.getKeycloakSession();
                EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
                new RealmDataCleaner(em).deleteRealmData(removed.getRealm().getId());
            }
        });

        KeycloakModelUtils.runJobInTransaction(factory, session -> {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            timer.schedule(new ClusterAwareScheduledTaskRunner(factory, new StatRebuildTask(lookbackDays), rebuildIntervalMs), rebuildIntervalMs, REBUILD_TASK_NAME);
        });

        Thread startup = new Thread( new ClusterAwareScheduledTaskRunner(factory, new StatRebuildTask(lookbackDays), rebuildIntervalMs), "rba-stat-rebuild-startup");
        startup.setDaemon(true);
        startup.start();
    }

    @Override
    public void close() {
    }
}
