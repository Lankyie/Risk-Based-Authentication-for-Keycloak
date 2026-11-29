package de.jlu.rba.model.feature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

class FeatureValuesTest {

    private Map<FeatureKey, String> createValidMap() {
        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

        values.put(FeatureKey.IP_ADDRESS, "192.168.1.1");
        values.put(FeatureKey.IP_COUNTRY, "DE");
        values.put(FeatureKey.IP_ASN, "AS123");
        values.put(FeatureKey.UA_STRING, "Mozilla/5.0");
        values.put(FeatureKey.UA_BROWSER, "Firefox");
        values.put(FeatureKey.UA_OS, "Linux");
        values.put(FeatureKey.UA_DEVICE_TYPE, "Desktop");
        values.put(FeatureKey.RTT_BUCKET, FeatureValues.UNRESOLVED);

        return values;
    }

    @Test
    void shouldThrowExceptionWhenMapIsNull() {
        assertThrows(NullPointerException.class, () -> new FeatureValues(null));
    }

    @Test
    void shouldThrowExceptionWhenKeyIsMissing() {
        Map<FeatureKey, String> map = createValidMap();
        map.remove(FeatureKey.IP_COUNTRY);

        IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> new FeatureValues(map));
        assertTrue(
                ex.getMessage().contains("Missing FeatureKey: IP_COUNTRY"),
                "Actual message was: " + ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenMapIsEmpty() {
        IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> new FeatureValues(Map.of()));
        assertTrue(
                ex.getMessage().contains("Missing FeatureKey: IP_ADDRESS"),
                "Actual message was: " + ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenValueIsNull() {
        Map<FeatureKey, String> map = new HashMap<>(createValidMap());
        map.put(FeatureKey.IP_ASN, null);

        IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> new FeatureValues(map));
        assertTrue(
                ex.getMessage().contains("Value for Key IP_ASN can not be null"),
                "Actual message was: " + ex.getMessage());
    }

    @Test
    void shouldBeImmuneToSourceMapMutation() {
        Map<FeatureKey, String> sourceMap = createValidMap();
        FeatureValues featureValues = new FeatureValues(sourceMap);

        sourceMap.put(FeatureKey.IP_ADDRESS, "10.0.0.1");

        assertEquals("192.168.1.1", featureValues.getValue(FeatureKey.IP_ADDRESS));
    }

    @Test
    void shouldPreventMutationOfReturnedMap() {
        FeatureValues featureValues = new FeatureValues(createValidMap());
        Map<FeatureKey, String> exportedMap = featureValues.values();

        assertThrows(UnsupportedOperationException.class, () -> exportedMap.put(FeatureKey.IP_ADDRESS, "10.0.0.1"));
        assertThrows(UnsupportedOperationException.class, () -> exportedMap.remove(FeatureKey.IP_ADDRESS));
    }

    @Test
    void shouldReturnCorrectValueAndRejectNullKey() {
        Map<FeatureKey, String> validMap = createValidMap();
        FeatureValues featureValues = new FeatureValues(validMap);

        for (FeatureKey key : FeatureKey.values()) {
            assertEquals(validMap.get(key), featureValues.getValue(key));
        }

        assertThrows(NullPointerException.class, () -> featureValues.getValue(null));
    }

    @Test
    void shouldAllowAndPreserveEmptyStringValue() {
        Map<FeatureKey, String> map = createValidMap();
        map.put(FeatureKey.UA_STRING, "");

        FeatureValues featureValues = new FeatureValues(map);

        assertEquals("", featureValues.getValue(FeatureKey.UA_STRING));
    }
}