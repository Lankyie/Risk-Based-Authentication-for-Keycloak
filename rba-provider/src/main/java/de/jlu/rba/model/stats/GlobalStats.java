package de.jlu.rba.model.stats;

import de.jlu.rba.model.feature.FeatureKey;

public interface GlobalStats {

    long numGlobal();

    long numUsers();

    long observations(FeatureKey key);

    long count(FeatureKey key, String aggregateValue);

    long parentTotal(StatEdge edge, String parentAggregateValue);

    long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue);

    long conditionalUnseen(FeatureKey parent, String parentAggregateValue);

    long distinct(FeatureKey key);
}
