package de.jlu.rba.persistence;

import java.util.UUID;

import jakarta.persistence.EntityManager;

public class LoginFailureWriter {
    
    private final EntityManager em;

    public LoginFailureWriter (EntityManager em) {
        this.em = em;
    }

    public void append (String realmId, String userId, long timestamp, String ipAddress) {
        RbaLoginFailureEntity entity = new RbaLoginFailureEntity();

        entity.setId(UUID.randomUUID().toString());
        entity.setRealmId(realmId);
        entity.setUserId(userId);
        entity.setTimestamp(timestamp);
        entity.setIpAddress(ipAddress);

        em.persist(entity);
    }
}
