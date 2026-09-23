package de.jlu.rba.persistence;

import java.util.UUID;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.ValueSurrogate;

public class LoginHistoryMapper {

    public RbaLoginHistoryEntity toEntity (LoginContext loginContext) {
        FeatureValues features = loginContext.features();
        RbaLoginHistoryEntity entity = new RbaLoginHistoryEntity();

        entity.setId(UUID.randomUUID().toString());
        entity.setRealmId(loginContext.metadata().realmId());
        entity.setUserId(loginContext.metadata().userId());
        entity.setTimestamp(loginContext.metadata().timestamp().toEpochMilli());
    
        entity.setIpAddress(features.getValue(FeatureKey.IP_ADDRESS));
        entity.setIpCountry(features.getValue(FeatureKey.IP_COUNTRY));
        entity.setIpAsn(features.getValue(FeatureKey.IP_ASN));
        entity.setUaString(features.getValue(FeatureKey.UA_STRING));
        entity.setUaStringSurrogate(ValueSurrogate.of(features.getValue(FeatureKey.UA_STRING)));
        entity.setUaBrowser(features.getValue(FeatureKey.UA_BROWSER));
        entity.setUaOs(features.getValue(FeatureKey.UA_OS));
        entity.setUaDeviceType(features.getValue(FeatureKey.UA_DEVICE_TYPE));
        
        entity.setRttRaw(loginContext.metadata().rttRaw());
        entity.setRttBucket(features.getValue(FeatureKey.RTT_BUCKET));

        return entity;
    }
}