package de.jlu.rba.rtt;

import java.security.SecureRandom;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public class RttEndpointProvider implements RealmResourceProvider {

    private final KeycloakSession session;
    private final boolean enabled;
    private final SecureRandom random;
    private final RttRateLimiter rttRateLimiter;

    public RttEndpointProvider(KeycloakSession session, boolean enabled, SecureRandom random,
            RttRateLimiter rttRateLimiter) {
        this.session = session;
        this.enabled = enabled;
        this.random = random;
        this.rttRateLimiter = rttRateLimiter;
    }

    @Override
    public Object getResource() {
        return enabled ? new RttResource(session, random, rttRateLimiter) : null;
    }

    @Override
    public void close() {
    }
}
