package de.jlu.rba.events;

import java.util.Objects;

import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakSessionTask;
import org.keycloak.models.utils.KeycloakModelUtils;

class KeycloakTransactionRunner implements TransactionRunner {

    private final KeycloakSessionFactory factory;

    KeycloakTransactionRunner(KeycloakSessionFactory factory) {
        this.factory = Objects.requireNonNull(factory);
    }

    @Override
    public void run(KeycloakSessionTask task) {
        KeycloakModelUtils.runJobInTransaction(factory, task);
    }
}
