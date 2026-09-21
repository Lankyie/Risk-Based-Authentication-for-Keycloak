package de.jlu.rba.events;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakSessionTask;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.provider.ProviderEvent;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import jakarta.persistence.EntityManager;

class RbaModelEventListenerTest {
        private static final int LOOKBACK_DAYS = 1780;
        private static final long REBUILD_INTERVAL_MS = 86_400_000L;
        private static final int RETENTION_DAYS = 1;
        private static final long RETENTION_INTERVAL_MS = 43_200_000L;
        private KeycloakSession session;
        private KeycloakSessionFactory factory;
        private EntityManager entityManager;
        private JpaConnectionProvider jpaConnectionProvider;
        private TimerProvider timer;
        private RbaModelEventListener listener;

        @BeforeEach
        void setUp() {
                session = mock(KeycloakSession.class);
                factory = mock(KeycloakSessionFactory.class);
                entityManager = mock(EntityManager.class);
                jpaConnectionProvider = mock(JpaConnectionProvider.class);
                timer = mock(TimerProvider.class);
                when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpaConnectionProvider);
                when(jpaConnectionProvider.getEntityManager()).thenReturn(entityManager);
                when(session.getProvider(TimerProvider.class)).thenReturn(timer);
                listener = new RbaModelEventListener(LOOKBACK_DAYS, REBUILD_INTERVAL_MS, RETENTION_DAYS,
                                RETENTION_INTERVAL_MS);
        }

        @Test
        void onEvent_PostMigration_InitializesScheduledTasks() {
                PostMigrationEvent event = new PostMigrationEvent(factory);
                try (MockedStatic<KeycloakModelUtils> modelUtils = mockRunJobInTransaction();
                                MockedConstruction<ClusterAwareScheduledTaskRunner> runners = Mockito
                                                .mockConstruction(ClusterAwareScheduledTaskRunner.class)) {
                        assertDoesNotThrow(() -> listener.onEvent(event));
                        List<ClusterAwareScheduledTaskRunner> constructed = runners.constructed();
                        assertEquals(2, constructed.size());
                        verify(constructed.get(0)).run();
                        verify(constructed.get(1)).run();
                        verify(timer).schedule(eq(constructed.get(0)), eq(REBUILD_INTERVAL_MS), eq("rba-stat-rebuild"));
                        verify(timer).schedule(eq(constructed.get(1)), eq(RETENTION_INTERVAL_MS),
                                        eq("rba-history-retention"));
                }
        }

        @Test
        void onEvent_PostMigration_ExecutesRebuildAndRetention() {
                PostMigrationEvent event = new PostMigrationEvent(factory);
                try (MockedStatic<KeycloakModelUtils> modelUtils = mockRunJobInTransaction();
                                MockedConstruction<ClusterAwareScheduledTaskRunner> runners = Mockito
                                                .mockConstruction(ClusterAwareScheduledTaskRunner.class)) {
                        assertDoesNotThrow(() -> listener.onEvent(event));
                        List<ClusterAwareScheduledTaskRunner> constructed = runners.constructed();
                        assertEquals(2, constructed.size());
                        verify(constructed.get(0)).run();
                        verify(constructed.get(1)).run();
                        verify(timer).schedule(eq(constructed.get(0)), eq(REBUILD_INTERVAL_MS), eq("rba-stat-rebuild"));
                        verify(timer).schedule(eq(constructed.get(1)), eq(RETENTION_INTERVAL_MS),
                                        eq("rba-history-retention"));
                }
        }

        @Test
        void onEvent_UnrelatedEvent_DoesNothing() {
                ProviderEvent event = mock(ProviderEvent.class);
                listener.onEvent(event);
                verifyNoInteractions(entityManager);
                verifyNoInteractions(timer);
        }

        private MockedStatic<KeycloakModelUtils> mockRunJobInTransaction() {
                MockedStatic<KeycloakModelUtils> modelUtils = Mockito.mockStatic(KeycloakModelUtils.class);
                modelUtils.when(() -> KeycloakModelUtils.runJobInTransaction(eq(factory),
                                any(KeycloakSessionTask.class))).thenAnswer(invocation -> {
                                        KeycloakSessionTask task = invocation.getArgument(1, KeycloakSessionTask.class);
                                        task.run(session);
                                        return null;
                                });
                return modelUtils;
        }
}