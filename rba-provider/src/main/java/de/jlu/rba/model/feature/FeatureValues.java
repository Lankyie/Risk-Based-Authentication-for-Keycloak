package de.jlu.rba.model.feature;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

public record FeatureValues(Map<FeatureKey, String> values) {
    
    public static final String UNRESOLVED = "__unresolved__";

    public FeatureValues {
        Objects.requireNonNull(values, "Feature-Map is not allowed to be null.");

        EnumMap<FeatureKey, String> copy = new EnumMap<>(FeatureKey.class);

        for (FeatureKey key : FeatureKey.values()) {
            if (!values.containsKey(key)) {
                throw new IllegalArgumentException("Missing FeatureKey: " + key);
            }
            String val = values.get(key);

            if (val == null) {
                throw new IllegalArgumentException("Value for Key " + key + " can not be null");
            }

            copy.put(key, val);
        }

        values = Collections.unmodifiableMap(copy);
    }

    public String getValue(FeatureKey key) {
        Objects.requireNonNull(key, "FeatureKey can not be null");
        return values.get(key);
    }
}