package de.jlu.rba.persistence;

import java.util.Objects;

import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakSessionTaskWithResult;
import org.keycloak.models.utils.KeycloakModelUtils;

public class KeycloakTransactionRunner implements TransactionRunner {

    private final KeycloakSessionFactory factory;

    public KeycloakTransactionRunner(KeycloakSessionFactory factory) {
        this.factory = Objects.requireNonNull(factory);
    }

    @Override
    public void run(KeycloakSessionTask task) {
        KeycloakModelUtils.runJobInTransaction(factory, task::run);
    }

    @Override
    public <V> V call(KeycloakSessionTaskWithResult<V> task) {
        return KeycloakModelUtils.runJobInTransactionWithResult(factory, task);
    }
}
