package de.jlu.rba.persistence;

import de.jlu.rba.model.feature.LoginContext;
import jakarta.persistence.EntityManager;

public class LoginHistoryWriter {
    
    private final EntityManager em;
    private final LoginHistoryMapper mapper = new LoginHistoryMapper();

    public LoginHistoryWriter(EntityManager em) {
        this.em = em;
    }

    public void append (LoginContext loginContext) {
        em.persist(mapper.toEntity(loginContext));
    }
}