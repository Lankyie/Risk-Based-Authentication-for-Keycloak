package de.jlu.rba.events;

import org.keycloak.Config.Scope;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

import de.jlu.rba.persistence.KeycloakTransactionRunner;

public class RbaEventListenerProviderFactory implements EventListenerProviderFactory {
    
    public static final String PROVIDER_ID = "rba-history-writer";

    private KeycloakSessionFactory sessionFactory;

    @Override
    public EventListenerProvider create (KeycloakSession session) {
        return new RbaEventListenerProvider(session, new KeycloakTransactionRunner(sessionFactory));
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init (Scope config) {
    } 

    @Override
    public void postInit (KeycloakSessionFactory factory) {
        this.sessionFactory = factory;
    }

    @Override
    public void close() {
    }
}
