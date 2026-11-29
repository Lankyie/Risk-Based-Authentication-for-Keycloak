package de.jlu.rba.persistence;

import de.jlu.rba.model.feature.FeatureLength;
import de.jlu.rba.model.feature.FeatureValues;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "RBA_LOGIN_HISTORY")

public class RbaLoginHistoryEntity {

    @Id
    @Column(name = "ID", length = 36)
    private String id;

    @Column(name = "REALM_ID", nullable = false, length = 36)
    private String realmId;

    @Column(name = "USER_ID", nullable = false, length = 36)
    private String userId;

    @Column(name = "TS", nullable = false)
    private long timestamp;

    @Column(name = "IP_ADDRESS", nullable = false, length =  FeatureLength.IP_ADDRESS)
    private String ipAddress;

    @Column(name = "IP_COUNTRY", nullable = false, length =  FeatureLength.IP_COUNTRY)
    private String ipCountry;

    @Column(name = "IP_ASN", nullable = false, length =  FeatureLength.IP_ASN)
    private String ipAsn;

    @Column(name = "UA_STRING", nullable = false, length =  FeatureLength.UA_STRING)
    private String uaString;

    @Column(name = "UA_BROWSER", nullable = false, length =  FeatureLength.UA_BROWSER)
    private String uaBrowser;

    @Column(name = "UA_OS", nullable = false, length =  FeatureLength.UA_OS)
    private String uaOs;

    @Column(name = "UA_DEVICE_TYPE", nullable = false, length =  FeatureLength.UA_DEVICE_TYPE)
    private String uaDeviceType;

    @Column(name = "UA_STRING_H", nullable = false, length =  FeatureLength.UA_STRING_SURROGATE)
    private String uaStringSurrogate;

    @Column(name = "RTT_RAW", nullable = false, length =  FeatureLength.RTT_RAW)
    private String rttRaw = FeatureValues.UNRESOLVED;

    @Column(name = "RTT_BUCKET", nullable = false, length =  FeatureLength.RTT_BUCKET)
    private String rttBucket = FeatureValues.UNRESOLVED;

    public String getRttRaw() {
        return rttRaw;
    }

    public void setRttRaw(String rttRaw) {
        this.rttRaw = rttRaw;
    }

    public String getRttBucket() {
        return rttBucket;
    }

    public void setRttBucket(String rttBucket) {
        this.rttBucket = rttBucket;
    }

    public RbaLoginHistoryEntity() {
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getRealmId() {
        return realmId;
    }

    public void setRealmId(String realmId) {
        this.realmId = realmId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(long timestamp) {
        this.timestamp = timestamp;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public String getIpCountry() {
        return ipCountry;
    }

    public void setIpCountry(String ipCountry) {
        this.ipCountry = ipCountry;
    }

    public String getIpAsn() {
        return ipAsn;
    }

    public void setIpAsn(String ipAsn) {
        this.ipAsn = ipAsn;
    }

    public String getUaString() {
        return uaString;
    }

    public void setUaString(String uaString) {
        this.uaString = uaString;
    }

    public String getUaBrowser() {
        return uaBrowser;
    }

    public void setUaBrowser(String uaBrowser) {
        this.uaBrowser = uaBrowser;
    }

    public String getUaOs() {
        return uaOs;
    }

    public void setUaOs(String uaOs) {
        this.uaOs = uaOs;
    }

    public String getUaDeviceType() {
        return uaDeviceType;
    }

    public void setUaDeviceType(String uaDeviceType) {
        this.uaDeviceType = uaDeviceType;
    }

    public String getUaStringSurrogate() {
        return uaStringSurrogate;
    }

    public void setUaStringSurrogate(String uaStringSurrogate) {
        this.uaStringSurrogate = uaStringSurrogate;
    }
}
