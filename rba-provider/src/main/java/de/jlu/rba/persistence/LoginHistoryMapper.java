package de.jlu.rba.persistence;

import java.util.UUID;

import org.jboss.logging.Logger;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureLength;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.feature.ValueSurrogate;

public class LoginHistoryMapper {

    private static final Logger logger = Logger.getLogger(LoginHistoryMapper.class);

    public RbaLoginHistoryEntity toEntity(LoginContext loginContext) {
        FeatureValues features = loginContext.features();
        RbaLoginHistoryEntity entity = new RbaLoginHistoryEntity();

        entity.setId(UUID.randomUUID().toString());
        entity.setRealmId(loginContext.metadata().realmId());
        entity.setUserId(loginContext.metadata().userId());
        entity.setTimestamp(loginContext.metadata().timestamp().toEpochMilli());

        String uaString = valueForColumn(features, FeatureKey.UA_STRING);

        entity.setIpAddress(valueForColumn(features, FeatureKey.IP_ADDRESS));
        entity.setIpCountry(valueForColumn(features, FeatureKey.IP_COUNTRY));
        entity.setIpAsn(valueForColumn(features, FeatureKey.IP_ASN));

        entity.setUaString(uaString);
        entity.setUaStringSurrogate(ValueSurrogate.of(uaString));
        entity.setUaBrowser(valueForColumn(features, FeatureKey.UA_BROWSER));
        entity.setUaOs(valueForColumn(features, FeatureKey.UA_OS));
        entity.setUaDeviceType(valueForColumn(features, FeatureKey.UA_DEVICE_TYPE));

        entity.setRttRaw(fitOrSentinel(loginContext.metadata().rttRaw(), "RTT_RAW", FeatureLength.RTT_RAW));
        entity.setRttBucket(valueForColumn(features, FeatureKey.RTT_BUCKET));

        return entity;
    }

    private String valueForColumn(FeatureValues features, FeatureKey key) {
        return fitOrSentinel(features.getValue(key), key.name(), key.getMaxLength());
    }

    private String fitOrSentinel(String value, String label, int maxLength) {
        if (value != null && value.length() > maxLength) {
            logger.warnf("RBA History %s exceeds its declared length (%d > %d), storing sentinel.", label,
                    value.length(),
                    maxLength);
            return FeatureValues.UNRESOLVED;
        }

        return value;
    }
}
