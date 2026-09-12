package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntSupplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import jakarta.persistence.TypedQuery;

@ExtendWith(MockitoExtension.class)
@Timeout(value = 5, unit = TimeUnit.SECONDS)
class HistoryRetentionTaskTest {

    @Mock
    private KeycloakSession outerSession;

    private final KeycloakSession innerSession = mock(KeycloakSession.class, withSettings().stubOnly());

    @Mock
    private KeycloakSessionFactory sessionFactory;

    @Mock
    private RealmProvider realmProvider;

    @Mock
    private RealmModel realm1;

    @Mock
    private RealmModel realm2;

    @BeforeEach
    void setUp() {
        when(outerSession.realms())
                .thenReturn(realmProvider);

        when(realmProvider.getRealmsStream())
                .thenReturn(Stream.of(realm1, realm2));

        when(realm1.getId())
                .thenReturn("realm-1");

        when(realm2.getId())
                .thenReturn("realm-2");

        when(outerSession.getKeycloakSessionFactory())
                .thenReturn(sessionFactory);
    }

    private Object executeKeycloakTask(
            Object task,
            KeycloakSession session) throws Exception {

        Method runMethod = task.getClass().getMethod("run", KeycloakSession.class);

        return runMethod.invoke(task, session);
    }

    @SuppressWarnings("unchecked")
    private JpaConnectionProvider createStubJpaProvider(
            IntSupplier rowCountSupplier) {

        TypedQuery<String> stubSelectQuery = (TypedQuery<String>) Proxy.newProxyInstance(
                TypedQuery.class.getClassLoader(),
                new Class<?>[] { TypedQuery.class },
                (proxy, method, args) -> {
                    if ("getResultList".equals(method.getName())) {
                        int count = rowCountSupplier.getAsInt();

                        return IntStream.range(0, count)
                                .mapToObj(i -> "id-" + i)
                                .collect(Collectors.toList());
                    }

                    if ("setParameter".equals(method.getName())
                            || "setMaxResults".equals(method.getName())) {
                        return proxy;
                    }

                    return null;
                });

        Query stubDeleteQuery = (Query) Proxy.newProxyInstance(
                Query.class.getClassLoader(),
                new Class<?>[] { Query.class },
                (proxy, method, args) -> {
                    if ("executeUpdate".equals(method.getName())) {
                        return rowCountSupplier.getAsInt();
                    }

                    if ("setParameter".equals(method.getName())) {
                        return proxy;
                    }

                    return null;
                });

        EntityManager stubEm = (EntityManager) Proxy.newProxyInstance(
                EntityManager.class.getClassLoader(),
                new Class<?>[] { EntityManager.class },
                (proxy, method, args) -> {
                    if ("createQuery".equals(method.getName())) {
                        if (args.length == 2
                                && String.class.equals(args[1])) {
                            return stubSelectQuery;
                        }

                        return stubDeleteQuery;
                    }

                    if ("createNativeQuery".equals(method.getName())) {
                        return stubDeleteQuery;
                    }

                    return null;
                });

        return new JpaConnectionProvider() {

            @Override
            public EntityManager getEntityManager() {
                return stubEm;
            }

            @Override
            public void close() {
            }
        };
    }

    @Test
    @DisplayName("Task processes history and failure batches until max batch limit")
    void runProcessesAllRealmsAndEnforcesMaxBatchLimit() {
        AtomicInteger invocationCounter = new AtomicInteger(0);

        JpaConnectionProvider stubProvider = createStubJpaProvider(() -> 1000);

        when(innerSession.getProvider(JpaConnectionProvider.class))
                .thenReturn(stubProvider);

        try (MockedStatic<KeycloakModelUtils> mockedUtils = mockStatic(KeycloakModelUtils.class)) {

            mockedUtils.when(() -> KeycloakModelUtils.runJobInTransactionWithResult(
                    eq(sessionFactory),
                    any()))
                    .thenAnswer(invocation -> {
                        invocationCounter.incrementAndGet();

                        return executeKeycloakTask(
                                invocation.getArgument(1),
                                innerSession);
                    });

            new HistoryRetentionTask(30)
                    .run(outerSession);

            assertEquals(
                    4000,
                    invocationCounter.get());
        }
    }

    @Test
    @DisplayName("Task continues while either history or failure batch is full")
    void runContinuesWhenEitherBatchIsFull() {
        AtomicInteger transactionCounter = new AtomicInteger(0);

        JpaConnectionProvider stubProvider = createStubJpaProvider(() -> {
            int transaction = transactionCounter.get();

            if (transaction == 1 || transaction == 2
                    || transaction == 3 || transaction == 4) {
                return 1000;
            }

            return 450;
        });

        when(innerSession.getProvider(JpaConnectionProvider.class))
                .thenReturn(stubProvider);

        try (MockedStatic<KeycloakModelUtils> mockedUtils = mockStatic(KeycloakModelUtils.class)) {

            mockedUtils.when(() -> KeycloakModelUtils.runJobInTransactionWithResult(
                    eq(sessionFactory),
                    any()))
                    .thenAnswer(invocation -> {
                        transactionCounter.incrementAndGet();

                        return executeKeycloakTask(
                                invocation.getArgument(1),
                                innerSession);
                    });

            new HistoryRetentionTask(30)
                    .run(outerSession);

            assertEquals(
                    8,
                    transactionCounter.get());
        }
    }

    @Test
    @DisplayName("Task stops only when both tables return a partial batch")
    void runStopsWhenBothBatchesArePartial() {
        AtomicInteger transactionCounter = new AtomicInteger(0);

        JpaConnectionProvider stubProvider = createStubJpaProvider(() -> {
            int transaction = transactionCounter.get();

            return transaction <= 4
                    ? 450
                    : 0;
        });

        when(innerSession.getProvider(JpaConnectionProvider.class))
                .thenReturn(stubProvider);

        try (MockedStatic<KeycloakModelUtils> mockedUtils = mockStatic(KeycloakModelUtils.class)) {

            mockedUtils.when(() -> KeycloakModelUtils.runJobInTransactionWithResult(
                    eq(sessionFactory),
                    any()))
                    .thenAnswer(invocation -> {
                        transactionCounter.incrementAndGet();

                        return executeKeycloakTask(
                                invocation.getArgument(1),
                                innerSession);
                    });

            new HistoryRetentionTask(30)
                    .run(outerSession);

            assertEquals(
                    4,
                    transactionCounter.get());
        }
    }
}