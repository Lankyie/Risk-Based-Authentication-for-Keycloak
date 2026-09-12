package de.jlu.rba.persistence;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.ScheduledTask;

public class StatRebuildTask implements ScheduledTask {

    private static final Logger logger = Logger.getLogger(StatRebuildTask.class);

    private final int lookbackDays;

    public StatRebuildTask(int lookbackDays) {
        if (lookbackDays <= 0) {
            throw new IllegalArgumentException("LookbackDays must be positive.");
        }
        this.lookbackDays = lookbackDays;
    }

    @Override
    public void run(KeycloakSession session) {
        long windowEndMs = Time.currentTimeMillis();
        long windowStartMs = windowEndMs - Duration.ofDays(lookbackDays).toMillis();
        
        Instant windowEnd = Instant.ofEpochMilli(windowEndMs);
        Instant windowStart = Instant.ofEpochMilli(windowStartMs);

        List<String> realmIds = session.realms().getRealmsStream()
                .map(RealmModel::getId)
                .toList();

        for (String realmId : realmIds) {
            try {
                KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), s -> {
                    long start = System.currentTimeMillis();
                    new StatRebuilder(s.getProvider(JpaConnectionProvider.class).getEntityManager(), windowStart,
                            windowEnd).rebuild(realmId);
                    logger.debugf("RBA statistics rebuilt for realm %s in %d ms.", realmId,
                            System.currentTimeMillis() - start);
                });
            } catch (RuntimeException e) {
                logger.errorf(e, "RBA statistics rebuild failed for realm %s, continuing", realmId);
            }
        }
    }
}
