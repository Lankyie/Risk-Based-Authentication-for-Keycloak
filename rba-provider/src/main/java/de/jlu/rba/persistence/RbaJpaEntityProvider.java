package de.jlu.rba.persistence;

import java.util.List;

import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;

public class RbaJpaEntityProvider implements JpaEntityProvider {
    @Override
    public List<Class<?>> getEntities() {
        return List.of(
            RbaLoginHistoryEntity.class,
            RbaLoginFailureEntity.class,
            RbaStatParentEntity.class,
            RbaStatNodeEntity.class,
            RbaStatGlobalEntity.class);
    }

    @Override
    public String getChangelogLocation() {
        return "META-INF/rba-changelog.xml";
    }

    @Override
    public String getFactoryId() {
        return RbaJpaEntityProviderFactory.ID;
    }

    @Override
    public void close () {
    }
}
