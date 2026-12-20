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

import de.jlu.rba.authentication.RbaErrorCodes;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.persistence.LoginContextCodec;
import de.jlu.rba.persistence.LoginFailureWriter;
import de.jlu.rba.persistence.LoginHistoryWriter;
import de.jlu.rba.persistence.TransactionRunner;
import jakarta.persistence.EntityManager;

public class RbaEventListenerProvider implements EventListenerProvider {

    public static final String FEATURES_NOTE = "rba.features";

    private static final Logger logger = Logger.getLogger(RbaEventListenerProvider.class);

    private final KeycloakSession session;
    private final TransactionRunner transactionRunner;

    RbaEventListenerProvider(KeycloakSession session, TransactionRunner transactionRunner) {
        this.session = session;
        this.transactionRunner = transactionRunner;
    }

    @Override
    public void onEvent(Event event) {
        if (event.getType() == EventType.LOGIN_ERROR) {
            recordLoginFailure(event);
            return;
        }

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
            logger.debugf("RBA History no note on login event for user %s, skipping history append.",
                    event.getUserId());
            return;
        }

        try {
            LoginContext loginContext = LoginContextCodec.decode(encoded, event.getRealmId(), event.getUserId());

            transactionRunner.run(ownSession -> {
                EntityManager em = ownSession.getProvider(JpaConnectionProvider.class).getEntityManager();

                new LoginHistoryWriter(em).append(loginContext);
            });

            // Note needs to be strictly removed only after the transaction completed
            // successfully
            userSession.removeNote(FEATURES_NOTE);

        } catch (RuntimeException e) {
            logger.error("RBA History failed to append login history.", e);
        }
    }

    private void recordLoginFailure(Event event) {
        String realmId = event.getRealmId();
        String userId = event.getUserId();

        if (RbaErrorCodes.isRbaError(event.getError())) {
            logger.debugf("RBA History skipping RBA login failure record for realm=%s user=%s error=%s.", realmId,
                    userId, event.getError());
            return;
        }
        if (realmId == null || realmId.isBlank() || userId == null || userId.isBlank()) {
            logger.debugf("RBA History skipping RBA login failure without realm/user identity.");
            return;
        }

        String ipAddress = resolveClientIp();

        try {
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            new LoginFailureWriter(em).append(realmId, userId, event.getTime(), ipAddress);
        } catch (RuntimeException e) {
            logger.error("RBA History failed to append login failure.", e);
        }
    }

    private String resolveClientIp() {
        if (session.getContext() == null || session.getContext().getConnection() == null) {
            return FeatureValues.UNRESOLVED;
        }

        String remoteAddr = session.getContext().getConnection().getRemoteAddr();

        if (remoteAddr == null || remoteAddr.isBlank()) {
            return FeatureValues.UNRESOLVED;
        }

        return remoteAddr;
    }

    @Override
    public void onEvent(AdminEvent adminEvent, boolean includeRepresentation) {
    }

    @Override
    public void close() {
    }
}
