package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.LoginContext;

class LoginHistoryPersistenceTest extends PersistenceTestBase {

    private static final String HISTORY_BY_USER = "SELECT h FROM RbaLoginHistoryEntity h"
            + " WHERE h.realmId = :realmId AND h.userId = :userId"
            + " ORDER BY h.timestamp DESC";

    private final LoginHistoryMapper mapper = new LoginHistoryMapper();

    private void persistAll(LoginContext... contexts) {
        for (LoginContext context : contexts) {
            em.persist(mapper.toEntity(context));
        }
        em.flush();
        em.clear();
    }

    private List<RbaLoginHistoryEntity> historyOf(String realmId, String userId) {
        return em.createQuery(HISTORY_BY_USER, RbaLoginHistoryEntity.class)
                .setParameter("realmId", realmId)
                .setParameter("userId", userId)
                .getResultList();
    }

    @Test
    void shouldRoundTripAllSevenFeatures() {
        persistAll(LoginContextFixtures.builder("realm-a", "user-1")
                .ip("ip-1").country("GB").asn("asn-42")
                .userAgent("ua-1").browser("Firefox").os("Linux").deviceType("Desktop")
                .build());

        RbaLoginHistoryEntity loaded = historyOf("realm-a", "user-1").get(0);

        assertEquals("ip-1", loaded.getIpAddress());
        assertEquals("GB", loaded.getIpCountry());
        assertEquals("asn-42", loaded.getIpAsn());
        assertEquals("ua-1", loaded.getUaString());
        assertEquals("Firefox", loaded.getUaBrowser());
        assertEquals("Linux", loaded.getUaOs());
        assertEquals("Desktop", loaded.getUaDeviceType());
    }

    @Test
    void shouldReturnHistoryNewestFirst() {
        persistAll(
                LoginContextFixtures.loginAt("realm-a", "user-1", Instant.ofEpochMilli(1_000)),
                LoginContextFixtures.loginAt("realm-a", "user-1", Instant.ofEpochMilli(3_000)),
                LoginContextFixtures.loginAt("realm-a", "user-1", Instant.ofEpochMilli(2_000)));

        assertEquals(List.of(3_000L, 2_000L, 1_000L),
                historyOf("realm-a", "user-1").stream()
                        .map(RbaLoginHistoryEntity::getTimestamp)
                        .toList());
    }

    @Test
    void shouldNotLeakAcrossRealmsForTheSameUserId() {
        persistAll(
                LoginContextFixtures.login("realm-a", "shared-user"),
                LoginContextFixtures.login("realm-b", "shared-user"),
                LoginContextFixtures.login("realm-b", "shared-user"));

        assertEquals(1, historyOf("realm-a", "shared-user").size());
        assertEquals(2, historyOf("realm-b", "shared-user").size());
    }

    @Test
    void shouldRejectNullFeatureColumn() {
        RbaLoginHistoryEntity entity = mapper.toEntity(LoginContextFixtures.login("realm-a", "user-1"));
        entity.setIpCountry(null);

        assertThrows(RuntimeException.class, () -> {
            em.persist(entity);
            em.flush();
        });
    }
}