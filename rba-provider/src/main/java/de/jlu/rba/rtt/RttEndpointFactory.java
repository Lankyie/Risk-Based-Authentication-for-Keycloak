package de.jlu.rba.rtt;

import java.security.SecureRandom;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

public class RttEndpointFactory implements RealmResourceProviderFactory {

    private static final Logger logger = Logger.getLogger(RttEndpointFactory.class);

    private final SecureRandom random = new SecureRandom();

    private final RttRateLimiter rttRateLimiter = new RttRateLimiter(RttConstants.RATE_LIMIT_MAX_ENTRIES, RttConstants.RATE_LIMIT_CAPACITY, RttConstants.RATE_LIMIT_TOKENS_PER_MINUTE);

    private boolean enabled;

    @Override
    public String getId() {
        return RttConstants.PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        enabled = config.getBoolean(RbaRttPrepareAuthenticatorFactory.RTT_ENABLED, false);        

        logger.infof("RBA: RTT endpoint rtt-enabled=%s", enabled);
    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new RttEndpointProvider(session, enabled, random, rttRateLimiter);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
