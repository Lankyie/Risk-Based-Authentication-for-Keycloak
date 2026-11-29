package de.jlu.rba.persistence;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;

public final class LoginContextCodec {
    
    private static final String SEPERATOR = "|";
    private static final String SEPERATOR_REGEX = "\\|";
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private LoginContextCodec() {
    }

    public static String encode(LoginContext loginContext) {
        StringBuilder sb = new StringBuilder();
        sb.append(loginContext.metadata().timestamp().toEpochMilli());
        sb.append(SEPERATOR).append(encodeValue(loginContext.metadata().rttRaw()));
        for (FeatureKey key : FeatureKey.values()) {
            sb.append(SEPERATOR).append(encodeValue(loginContext.features().getValue(key)));
        }
        return sb.toString();
    }

    public static LoginContext decode (String encoded, String realmId, String userId) {
        Objects.requireNonNull(encoded, "Encoded note must not be null.");
        String[] parts = encoded.split(SEPERATOR_REGEX, -1);
        FeatureKey[] keys = FeatureKey.values();
    
        if (parts.length != (keys.length + 2)) {
            throw new IllegalArgumentException(
                "Malformed login context note: expected " + (keys.length + 1)
                + " parts, got " + parts.length);
        }

        Instant timestamp = Instant.ofEpochMilli(Long.parseLong(parts[0]));
        String rttRaw = decodeValue(parts[1]);

        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
        for (int i = 0; i < keys.length; i++) {
            values.put(keys[i], decodeValue(parts[i + 2]));
        }

        return new LoginContext(new FeatureValues(values), new EventMetadata(realmId, userId, timestamp, rttRaw));
    }

    private static String encodeValue (String value) {
        return ENCODER.encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeValue (String encoded) {
        return new String(DECODER.decode(encoded), StandardCharsets.UTF_8);
    }
}
