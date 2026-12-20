package de.jlu.rba.events;

import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.provider.ProviderEvent;
import org.keycloak.provider.ProviderEventListener;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;

import de.jlu.rba.persistence.HistoryRetentionTask;
import de.jlu.rba.persistence.RbaDataCleaner;
import de.jlu.rba.persistence.StatRebuildTask;
import jakarta.persistence.EntityManager;

public class RbaModelEventListener implements ProviderEventListener {

    private static final Logger logger = Logger.getLogger(RbaModelEventListener.class);

    private static final String REBUILD_TASK_NAME = "rba-stat-rebuild";
    private static final String RETENTION_TASK_NAME = "rba-history-retention";

    private final int lookbackDays;
    private final long rebuildIntervalMs;
    private final int retentionDays;
    private final long retentionIntervalMs;

    public RbaModelEventListener(int lookbackDays, long rebuildIntervalMs, int retentionDays,
            long retentionIntervalMs) {
        this.lookbackDays = lookbackDays;
        this.rebuildIntervalMs = rebuildIntervalMs;
        this.retentionDays = retentionDays;
        this.retentionIntervalMs = retentionIntervalMs;
    }

    @Override
    public void onEvent(ProviderEvent event) {
        if (event instanceof PostMigrationEvent postMigrationEvent) {
            setupScheduledTasks(postMigrationEvent.getFactory());
        } else if (event instanceof RealmModel.RealmRemovedEvent realmRemovedEvent) {
            handleRealmRemoved(realmRemovedEvent);
        } else if (event instanceof UserModel.UserRemovedEvent userRemovedEvent) {
            handleUserRemoved(userRemovedEvent);
        }
    }

    private void setupScheduledTasks(KeycloakSessionFactory factory) {
        ClusterAwareScheduledTaskRunner rebuildRunner = new ClusterAwareScheduledTaskRunner(factory,
                new StatRebuildTask(lookbackDays, rebuildIntervalMs), rebuildIntervalMs);
        ClusterAwareScheduledTaskRunner retentionRunner = new ClusterAwareScheduledTaskRunner(factory,
                new HistoryRetentionTask(retentionDays), retentionIntervalMs);

        rebuildRunner.run();
        retentionRunner.run();

        KeycloakModelUtils.runJobInTransaction(factory, session -> {
            TimerProvider timer = session.getProvider(TimerProvider.class);

            timer.schedule(rebuildRunner, rebuildIntervalMs, REBUILD_TASK_NAME);
            timer.schedule(retentionRunner, retentionIntervalMs, RETENTION_TASK_NAME);
            logger.infof(
                    "RBA Stats / History scheduled statistics rebuild every %d ms and history retention every %d ms.",
                    rebuildIntervalMs, retentionIntervalMs);
        });
    }

    private void handleRealmRemoved(RealmModel.RealmRemovedEvent event) {
        KeycloakSession session = event.getKeycloakSession();
        String realmId = event.getRealm().getId();
        logger.infof("RBA History handling RealmRemovedEvent for realm %s", realmId);

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        RbaDataCleaner cleaner = new RbaDataCleaner(em);
        cleaner.deleteRealmData(realmId);
    }

    private void handleUserRemoved(UserModel.UserRemovedEvent event) {
        KeycloakSession session = event.getKeycloakSession();
        RealmModel realm = event.getRealm();
        UserModel user = event.getUser();

        if (realm == null || user == null) {
            return;
        }

        logger.infof("RBA History handling UserRemovedEvent for user %s in realm %s", user.getId(), realm.getId());

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        RbaDataCleaner cleaner = new RbaDataCleaner(em);
        cleaner.deleteUserHistory(realm.getId(), user.getId());
    }
}
