package de.jlu.rba.model.engine;

import java.util.Arrays;
import java.util.Objects;
import java.util.function.ToDoubleFunction;

import de.jlu.rba.model.feature.FeatureKey;

final class FnnInputs {

    private static final FeatureKey[] FEATURE_ORDER = {
            FeatureKey.IP_ADDRESS,
            FeatureKey.IP_ASN,
            FeatureKey.IP_COUNTRY,
            FeatureKey.UA_STRING,
            FeatureKey.UA_BROWSER,
            FeatureKey.UA_OS,
            FeatureKey.UA_DEVICE_TYPE
    };

    private static final int FEATURE_COUNT = FEATURE_ORDER.length;
    private static final int LOCAL_OFFSET = 0;
    private static final int GLOBAL_OFFSET = FEATURE_COUNT;
    private static final int PRIOR_LEGITIMATE_INDEX = 2 * FEATURE_COUNT;
    private static final int PRIOR_ATTACK_INDEX = PRIOR_LEGITIMATE_INDEX + 1;
    private static final int INPUT_COUNT = FEATURE_COUNT * 2 + 2;
    static final String EXPECTED_TOPOLOGY = "16 -> 5x48 -> 1";

    private static final String[] DECLARED_ORDER = createDeclaredOrder();

    private FnnInputs() {
    }

    static String[] declaredOrder() {
        return DECLARED_ORDER.clone();
    }

    static FeatureKey[] featureOrder() {
        return FEATURE_ORDER.clone();
    }

    static void requireMatches(FnnModel model) {
        Objects.requireNonNull(model, "FNN model must not be null.");

        if (model.inputOrder() == null) {
            throw new IllegalArgumentException("RBA FNN: model topology mismatch: expected " + EXPECTED_TOPOLOGY + ". Input order must not be null.");
        }

        String[] actual = model.inputOrder().split(" ");
        String[] expected = declaredOrder();

        if (actual.length != INPUT_COUNT || !Arrays.equals(expected, actual)) {
            throw new IllegalArgumentException("RBA FNN: incompatible model input definition. Expected topology " + EXPECTED_TOPOLOGY + " with input order [" + String.join(" ", expected) + "], got [" + model.inputOrder() + "].");
        }
    }

    static double[] assemble(ToDoubleFunction<FeatureKey> local, ToDoubleFunction<FeatureKey> global, double pUserL, double pUserA) {
        Objects.requireNonNull(local, "local must not be null.");
        Objects.requireNonNull(global, "global must not be null.");

        double[] inputs = new double[INPUT_COUNT];

        for (int i = 0; i < FEATURE_COUNT; i++) {
            FeatureKey feature = FEATURE_ORDER[i];

            inputs[LOCAL_OFFSET + i] = local.applyAsDouble(feature);
            inputs[GLOBAL_OFFSET + i] = global.applyAsDouble(feature);
        }

        inputs[PRIOR_LEGITIMATE_INDEX] = pUserL;
        inputs[PRIOR_ATTACK_INDEX] = pUserA;

        return inputs;
    }

    private static String[] createDeclaredOrder() {
        String[] order = new String[INPUT_COUNT];

        for (int i = 0; i < FEATURE_COUNT; i++) {
            String key = FEATURE_ORDER[i].getKey();
            order[LOCAL_OFFSET + i] = "local:" + key;
            order[GLOBAL_OFFSET + i] = "global:" + key;
        }

        order[PRIOR_LEGITIMATE_INDEX] = "prior:p_user_given_legitimate";
        order[PRIOR_ATTACK_INDEX] = "prior:p_user_given_attack";

        return order;
    }
}
