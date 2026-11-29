package de.jlu.rba.model.feature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

class FeatureKeyTest {

    @Test
    void shouldMapLowercaseKeyToEnumConstant() {
        assertEquals(FeatureKey.IP_ASN, FeatureKey.fromKey("ip_asn"));
    }

    @Test
    void shouldRejectUppercaseKeyToEnforceExactCaseMapping() {
        assertThrows(IllegalArgumentException.class, () -> FeatureKey.fromKey("IP_ASN"));
    }

    @Test
    void shouldPerformRoundTripMappingForAllConstants() {
        for (FeatureKey key : FeatureKey.values()) {
            assertSame(key, FeatureKey.fromKey(key.getKey()));
        }
    }

    @Test
    void shouldEnsureAllKeysAreUnique() {
        Set<String> uniqueKeys = Arrays.stream(FeatureKey.values())
                .map(FeatureKey::getKey)
                .collect(Collectors.toSet());

        assertEquals(FeatureKey.values().length, uniqueKeys.size());
    }

    @Test
    void shouldRejectNullKey() {
        assertThrows(IllegalArgumentException.class, () -> FeatureKey.fromKey(null));
    }
}