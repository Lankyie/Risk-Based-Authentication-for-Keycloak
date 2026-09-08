package de.jlu.rba.events;

import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;

import de.jlu.rba.model.LoginContext;
import de.jlu.rba.persistence.LoginContextCodec;
import de.jlu.rba.persistence.LoginHistoryWriter;
import jakarta.persistence.EntityManager;

public class RbaEventListenerProvider implements EventListenerProvider {

    public static final String FEATURES_NOTE = "rba.features";
    public static final String MODE_NOTE = "rba.mode";

    private static final Logger logger = Logger.getLogger(RbaEventListenerProvider.class);

    private final KeycloakSession session;

    public RbaEventListenerProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void onEvent(Event event) {
        if (event.getType() != EventType.LOGIN || event.getSessionId() == null) {
            return;
        }

        RealmModel realm = session.realms().getRealm(event.getRealmId());
        if (realm == null) {
            return;
        }

        UserSessionModel userSession = session.sessions().getUserSession(realm, event.getSessionId());
        if (userSession == null) {
            return;
        }

        String encoded = userSession.getNote(FEATURES_NOTE);
        if (encoded == null || encoded.isEmpty()) {
            logger.debugf("No RBA note on login event for user %s, skipping history append.", event.getUserId());
            return;
        }

        try {
            LoginContext loginContext = LoginContextCodec.decode(encoded, event.getRealmId(), event.getUserId());
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            new LoginHistoryWriter(em).append(loginContext);
            userSession.removeNote(FEATURES_NOTE);
        } catch (RuntimeException e) {
            logger.error("Failed to append RBA login history.", e);
        }
    }

    @Override
    public void onEvent(AdminEvent adminEvent, boolean includeRepresentation) {
    }

    @Override
    public void close() {
    }
}
