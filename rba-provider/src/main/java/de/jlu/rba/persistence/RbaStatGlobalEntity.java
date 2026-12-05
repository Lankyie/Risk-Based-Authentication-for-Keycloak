package de.jlu.rba.persistence;

import org.hibernate.annotations.Immutable;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Immutable 
@Table(name = "RBA_STAT_GLOBAL")
public class RbaStatGlobalEntity {
    
    @Id
    @Column(name = "REALM_ID", length = 36, nullable = false)
    private String realmId;

    @Column(name = "NUM_GLOBAL", nullable = false)
    private long numGlobal;

    @Column(name = "NUM_USERS", nullable = false)
    private long numUsers;

    @Column(name = "WINDOW_START", nullable = false)
    private long windowStart;

    @Column(name = "WINDOW_END", nullable = false)
    private long windowEnd;

    @Column(name = "NUM_GLOBAL_IP_ADDRESS", nullable = false)
    private long numGlobalIpAddress;

    @Column(name = "NUM_GLOBAL_IP_ASN", nullable = false)
    private long numGlobalIpAsn;

    @Column(name = "NUM_GLOBAL_IP_COUNTRY", nullable = false)
    private long numGlobalIpCountry;

    @Column(name = "NUM_GLOBAL_UA_STRING", nullable = false)
    private long numGlobalUaString;

    @Column(name = "NUM_GLOBAL_UA_BROWSER", nullable = false)
    private long numGlobalUaBrowser;

    @Column(name = "NUM_GLOBAL_UA_OS", nullable = false)
    private long numGlobalUaOs;

    @Column(name = "NUM_GLOBAL_UA_DEVICE_TYPE", nullable = false)
    private long numGlobalUaDeviceType;

    @Column(name = "NUM_GLOBAL_RTT_BUCKET", nullable = false)
    private long numGlobalRttBucket;

    protected RbaStatGlobalEntity() {
    }

    public String getRealmId() {
        return realmId;
    }

    public long getNumGlobal() {
        return numGlobal;
    }

    public long getNumUsers() {
        return numUsers;
    }

    public long getWindowStart() {
        return windowStart;
    }

    public long getWindowEnd() {
        return windowEnd;
    }

    public long getNumGlobalIpAddress() {
        return numGlobalIpAddress;
    }

    public long getNumGlobalIpAsn() {
        return numGlobalIpAsn;
    }

    public long getNumGlobalIpCountry() {
        return numGlobalIpCountry;
    }

    public long getNumGlobalUaString() {
        return numGlobalUaString;
    }

    public long getNumGlobalUaBrowser() {
        return numGlobalUaBrowser;
    }

    public long getNumGlobalUaOs() {
        return numGlobalUaOs;
    }

    public long getNumGlobalUaDeviceType() {
        return numGlobalUaDeviceType;
    }

    public long getNumGlobalRttBucket() {
        return numGlobalRttBucket;
    }
   
}