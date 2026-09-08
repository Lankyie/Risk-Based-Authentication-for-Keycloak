package de.jlu.rba.persistence;

import java.sql.Connection;
import java.sql.DriverManager;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Persistence;
import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;

abstract class PersistenceTestBase {

    private static final String JDBC_URL = "jdbc:h2:mem:rba;DB_CLOSE_DELAY=-1";

    private static EntityManagerFactory emf;

    protected EntityManager em;

    @BeforeAll
    static void createSchema() throws Exception {
        try (Connection connection = DriverManager.getConnection(JDBC_URL, "sa", "")) {
            Database database = DatabaseFactory.getInstance()
                    .findCorrectDatabaseImplementation(new JdbcConnection(connection));
            try (Liquibase liquibase = new Liquibase("META-INF/rba-changelog.xml",
                    new ClassLoaderResourceAccessor(), database)) {
                liquibase.update(new Contexts(), new LabelExpression());
            }
        }
        emf = Persistence.createEntityManagerFactory("rba-test");
    }

    @AfterAll
    static void closeFactory() {
        if (emf != null) {
            emf.close();
            emf = null;
        }
    }

    @BeforeEach
    void openTransaction() {
        em = emf.createEntityManager();
        em.getTransaction().begin();
    }

    @AfterEach
    void rollbackTransaction() {
        if (em != null) {
            if (em.getTransaction().isActive()) {
                em.getTransaction().rollback();
            }
            em.close();
            em = null;
        }
    }
}