package de.jlu.rba.persistence;

import de.jlu.rba.model.FeatureValues;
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

    @Column(name = "IP_ADDRESS", nullable = false, length = 45)
    private String ipAddress;

    @Column(name = "IP_COUNTRY", nullable = false, length = 64)
    private String ipCountry;

    @Column(name = "IP_ASN", nullable = false, length = 32)
    private String ipAsn;

    @Column(name = "UA_STRING", nullable = false, length = 512)
    private String uaString;

    @Column(name = "UA_BROWSER", nullable = false, length = 64)
    private String uaBrowser;

    @Column(name = "UA_OS", nullable = false, length = 64)
    private String uaOs;

    @Column(name = "UA_DEVICE_TYPE", nullable = false, length = 32)
    private String uaDeviceType;

    @Column(name = "UA_STRING_H", nullable = false, length = 64)
    private String uaStringSurrogate;

    @Column(name = "RTT_RAW", nullable = false, length = 32)
    private String rttRaw = FeatureValues.UNRESOLVED;

    @Column(name = "RTT_BUCKET", nullable = false, length = 32)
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
