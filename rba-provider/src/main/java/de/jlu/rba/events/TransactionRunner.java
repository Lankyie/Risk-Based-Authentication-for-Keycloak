package de.jlu.rba.events;

import org.keycloak.models.KeycloakSessionTask;

@FunctionalInterface
public interface TransactionRunner {
    void run(KeycloakSessionTask task);
}
