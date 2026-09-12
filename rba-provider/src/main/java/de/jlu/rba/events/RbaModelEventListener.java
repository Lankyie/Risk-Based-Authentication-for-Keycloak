package de.jlu.rba.events;

import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderEvent;
import org.keycloak.provider.ProviderEventListener;

import de.jlu.rba.persistence.RbaDataCleaner;
import jakarta.persistence.EntityManager;

public class RbaModelEventListener implements ProviderEventListener {

    private static final Logger logger = Logger.getLogger(RbaModelEventListener.class);

    @Override
    public void onEvent(ProviderEvent event) {
        if (event instanceof RealmModel.RealmRemovedEvent realmRemovedEvent) {
            handleRealmRemoved(realmRemovedEvent);
        } else if (event instanceof UserModel.UserRemovedEvent userRemovedEvent) {
            handleUserRemoved(userRemovedEvent);
        }
    }

    private void handleRealmRemoved(RealmModel.RealmRemovedEvent event) {
        KeycloakSession session = event.getKeycloakSession();
        String realmId = event.getRealm().getId();
        logger.infof("Handling RealmRemovedEvent for realm %s", realmId);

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

        logger.infof("Handling UserRemovedEvent for user %s in realm %s", user.getId(), realm.getId());

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        RbaDataCleaner cleaner = new RbaDataCleaner(em);
        cleaner.deleteUserHistory(realm.getId(), user.getId());
    }
}
