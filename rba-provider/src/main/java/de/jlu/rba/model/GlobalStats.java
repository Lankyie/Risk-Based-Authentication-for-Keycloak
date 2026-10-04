package de.jlu.rba.model;

public interface GlobalStats {
    
    long numGlobal();

    long numUsers();

    long observations(FeatureKey key);

    long count (FeatureKey key, String aggregateValue);

    long parentTotal (StatEdge edge, String parentAggregateValue);

    long nodeCount (StatEdge edge, String parentAggregateValue, String childAggregateValue);

    long conditionalUnseen (FeatureKey parent, String parentAggregateValue);

    long globalUnseen (FeatureKey key); 
}
