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

    private final RttRateLimiter rttRateLimiter = new RttRateLimiter(RttConstants.RATE_LIMIT_MAX_ENTRIES,
            RttConstants.RATE_LIMIT_CAPACITY, RttConstants.RATE_LIMIT_TOKENS_PER_MINUTE);

    private boolean rttEnabled;

    @Override
    public String getId() {
        return RttConstants.PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        this.rttEnabled = RttConfig.resolveFromSource(config, "realm-restapi-extension/" + RttConstants.PROVIDER_ID);
        logger.infof("RBA RTT Endpoint initialized: rtt-enabled=%s (from %s)", this.rttEnabled, RttConfig.SOURCE_LABEL);
    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new RttEndpointProvider(session, rttEnabled, random, rttRateLimiter);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
