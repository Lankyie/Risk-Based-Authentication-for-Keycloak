package de.jlu.rba.persistence;

import java.util.concurrent.atomic.AtomicReference;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionTaskWithResult;

@FunctionalInterface
public interface TransactionRunner {
    void run(KeycloakSessionTask task);

    default <V> V call(KeycloakSessionTaskWithResult<V> task) {
        AtomicReference<V> result = new AtomicReference<>();
        run(session -> result.set(task.run(session)));
        return result.get();
    }

    @FunctionalInterface
    interface KeycloakSessionTask {
        void run(KeycloakSession session);
    }
}
