package de.jlu.rba.model.engine;

import java.util.LinkedHashMap;
import java.util.Map;

import de.jlu.rba.model.feature.FeatureKey;

public final class FeatureWeightingsFactory {

        private FeatureWeightingsFactory() {
        }

        public static FeatureWeightings defaultWeightings(boolean rttEnabled) {
                Map<FeatureKey, Map<FeatureKey, Double>> weights = new LinkedHashMap<>();

                weights.put(FeatureKey.IP_ADDRESS,
                                Map.of(FeatureKey.IP_ADDRESS, 0.6, FeatureKey.IP_ASN, 0.3, FeatureKey.IP_COUNTRY,
                                                0.1));
                weights.put(FeatureKey.UA_STRING,
                                Map.of(FeatureKey.UA_STRING, 0.5387, FeatureKey.UA_BROWSER, 0.2680, FeatureKey.UA_OS,
                                                0.1882,
                                                FeatureKey.UA_DEVICE_TYPE, 0.0051));

                if (rttEnabled) {
                        weights.put(FeatureKey.RTT_BUCKET, Map.of(FeatureKey.RTT_BUCKET, 1.0));
                }
                return FeatureWeightings.of(weights);

        }
}