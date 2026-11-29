package de.jlu.rba.persistence;

import java.util.Objects;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.StatEdge;

public final class RepositoryGlobalStats implements GlobalStats {

    private final StatRepository repository;
    private final String realmId;

    public RepositoryGlobalStats(StatRepository repository, String realmId) {
        this.repository = Objects.requireNonNull(repository, "Repository must not be null.");
        this.realmId = Objects.requireNonNull(realmId, "Realm id must not be null.");
    }

    @Override
    public long numGlobal() {
        return repository.numGlobal(realmId);
    }

    @Override
    public long numUsers() {
        return repository.numUsers(realmId);
    }

    @Override
    public long observations(FeatureKey key) {
        return repository.globalObservations(realmId, key);
    }

    @Override
    public long count(FeatureKey key, String aggregateValue) {
        return repository.count(realmId, key, aggregateValue);
    }

    @Override
    public long parentTotal(StatEdge edge, String parentAggregateValue) {
        return repository.parentTotal(realmId, edge, parentAggregateValue);
    }

    @Override
    public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
        return repository.nodeCount(realmId, edge, parentAggregateValue, childAggregateValue);
    }

    @Override
    public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
        return repository.conditionalUnseen(realmId, parent, parentAggregateValue);
    }

    @Override
    public long distinct(FeatureKey key) {
        return repository.distinct(realmId, key);
    }
}