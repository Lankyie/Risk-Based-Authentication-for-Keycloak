package de.jlu.rba.rtt;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public class RttEndpointProvider implements RealmResourceProvider {

    private final KeycloakSession session;
    private final boolean enabled;

    public RttEndpointProvider(KeycloakSession session, boolean enabled) {
        this.session = session;
        this.enabled = enabled;
    }

    @Override
    public Object getResource() {
        return enabled ? new RttResource(session) : null;
    }

    @Override
    public void close() {
    }
}
