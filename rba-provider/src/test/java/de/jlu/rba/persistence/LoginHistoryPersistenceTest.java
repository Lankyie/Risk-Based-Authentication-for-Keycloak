package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.LoginContext;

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

    @ParameterizedTest
    @EnumSource(FeatureKey.class)
    void columnAcceptsExactlyDeclaredMaximumLength(FeatureKey key) {
        RbaLoginHistoryEntity entity = mapper.toEntity(
                LoginContextFixtures.login("realm-a", "user-1"));

        String value = "a".repeat(key.getMaxLength());
        setFeatureValue(entity, key, value);

        em.persist(entity);
        em.flush();
        em.clear();

        RbaLoginHistoryEntity loaded = em.find(RbaLoginHistoryEntity.class, entity.getId());

        assertEquals(value, getFeatureValue(loaded, key));
    }

    @ParameterizedTest
    @EnumSource(FeatureKey.class)
    void columnRejectsOneCharacterBeyondDeclaredMaximumLength(FeatureKey key) {
        RbaLoginHistoryEntity entity = mapper.toEntity(
                LoginContextFixtures.login("realm-a", "user-1"));

        setFeatureValue(
                entity,
                key,
                "a".repeat(key.getMaxLength() + 1));

        assertThrows(RuntimeException.class, () -> {
            em.persist(entity);
            em.flush();
        });
    }

    private void setFeatureValue(
            RbaLoginHistoryEntity entity,
            FeatureKey key,
            String value) {

        switch (key) {
            case IP_ADDRESS -> entity.setIpAddress(value);
            case IP_ASN -> entity.setIpAsn(value);
            case IP_COUNTRY -> entity.setIpCountry(value);
            case UA_STRING -> entity.setUaString(value);
            case UA_BROWSER -> entity.setUaBrowser(value);
            case UA_OS -> entity.setUaOs(value);
            case UA_DEVICE_TYPE -> entity.setUaDeviceType(value);
            case RTT_BUCKET -> entity.setRttBucket(value);
        }
    }

    private String getFeatureValue(
            RbaLoginHistoryEntity entity,
            FeatureKey key) {

        return switch (key) {
            case IP_ADDRESS -> entity.getIpAddress();
            case IP_ASN -> entity.getIpAsn();
            case IP_COUNTRY -> entity.getIpCountry();
            case UA_STRING -> entity.getUaString();
            case UA_BROWSER -> entity.getUaBrowser();
            case UA_OS -> entity.getUaOs();
            case UA_DEVICE_TYPE -> entity.getUaDeviceType();
            case RTT_BUCKET -> entity.getRttBucket();
        };
    }
}
