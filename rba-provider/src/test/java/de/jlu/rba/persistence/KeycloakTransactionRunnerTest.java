package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.mockito.MockedStatic;

class KeycloakTransactionRunnerTest {

    @Test
    void rejectsNullFactory() {
        assertThrows(NullPointerException.class, () -> new KeycloakTransactionRunner(null));
    }

    @Test
    void runDelegatesToKeycloakModelUtils() {
        KeycloakSessionFactory factory = mock(KeycloakSessionFactory.class);
        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakTransactionRunner runner = new KeycloakTransactionRunner(factory);
        TransactionRunner.KeycloakSessionTask task = mock(TransactionRunner.KeycloakSessionTask.class);

        try (MockedStatic<KeycloakModelUtils> utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.runJobInTransaction(eq(factory), any()))
                    .thenAnswer(invocation -> {
                        org.keycloak.models.KeycloakSessionTask keycloakTask = invocation.getArgument(1);
                        keycloakTask.run(session);
                        return null;
                    });

            runner.run(task);

            verify(task).run(session);
            utils.verify(() -> KeycloakModelUtils.runJobInTransaction(eq(factory), any()));
        }
    }

    @Test
    void callDelegatesToRunJobInTransactionWithResult() {
        KeycloakSessionFactory factory = mock(KeycloakSessionFactory.class);
        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakTransactionRunner runner = new KeycloakTransactionRunner(factory);

        try (MockedStatic<KeycloakModelUtils> utils = mockStatic(KeycloakModelUtils.class)) {
            utils.when(() -> KeycloakModelUtils.runJobInTransactionWithResult(eq(factory), any()))
                    .thenAnswer(invocation -> {
                        org.keycloak.models.KeycloakSessionTaskWithResult<String> keycloakTask = invocation
                                .getArgument(1);
                        return keycloakTask.run(session);
                    });

            String result = runner.call(s -> s == session ? "ok" : "wrong");

            assertEquals("ok", result);
            utils.verify(() -> KeycloakModelUtils.runJobInTransactionWithResult(eq(factory), any()));
        }
    }
}