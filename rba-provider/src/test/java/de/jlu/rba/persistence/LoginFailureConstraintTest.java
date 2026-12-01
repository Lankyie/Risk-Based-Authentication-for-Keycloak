package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import jakarta.persistence.PersistenceException;

class LoginFailureConstraintTest extends PersistenceTestBase {

    @Test
    void shouldRejectDuplicatePrimaryKeyOnRbaLoginFailure() {
        String duplicateId = UUID.randomUUID().toString();
        Instant now = Instant.parse("2026-03-01T12:00:00Z");

        em.createNativeQuery(
                "INSERT INTO RBA_LOGIN_FAILURE (ID, REALM_ID, USER_ID, TS, IP_ADDRESS) "
                        + "VALUES (:id, :realmId, :userId, :ts, :ip)")
                .setParameter("id", duplicateId)
                .setParameter("realmId", "realm-a")
                .setParameter("userId", "user-1")
                .setParameter("ts", now.toEpochMilli())
                .setParameter("ip", "198.51.100.10")
                .executeUpdate();
        em.flush();
        em.clear();

        assertThrows(PersistenceException.class, () -> {
            em.createNativeQuery(
                    "INSERT INTO RBA_LOGIN_FAILURE (ID, REALM_ID, USER_ID, TS, IP_ADDRESS) "
                            + "VALUES (:id, :realmId, :userId, :ts, :ip)")
                    .setParameter("id", duplicateId)
                    .setParameter("realmId", "realm-a")
                    .setParameter("userId", "user-2")
                    .setParameter("ts", now.plusSeconds(5).toEpochMilli())
                    .setParameter("ip", "198.51.100.11")
                    .executeUpdate();
            em.flush();
        });
    }
}