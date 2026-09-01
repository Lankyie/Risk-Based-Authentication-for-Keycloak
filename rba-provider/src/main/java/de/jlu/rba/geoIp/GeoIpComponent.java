package de.jlu.rba.geoIp;

import java.io.IOException;
import java.net.InetAddress;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.RiskSource;
import de.jlu.rba.model.RiskSourceComponent;

public class GeoIpComponent implements RiskSourceComponent {
    private final GeoIpService geoIpService;
    private final boolean isAvailable;

    public GeoIpComponent(GeoIpService geoIpService, boolean isAvailable) {
        this.geoIpService = geoIpService;
        this.isAvailable = isAvailable && geoIpService != null;
    }

    public boolean isAvailable() {
        return isAvailable;
    }

    public RiskSource source() {
        return RiskSource.GEOIP;
    }

    public String getCountryCode(InetAddress ipAddress) throws IOException, GeoIp2Exception {
        if (!isAvailable || geoIpService == null) {
            throw new IllegalStateException("GeoIpComponent is unavailable.");
        }
        return geoIpService.getCountryCode(ipAddress);
    }

    public String getAsn(InetAddress ipAddress) throws IOException, GeoIp2Exception {
        if (!isAvailable || geoIpService == null) {
            throw new IllegalStateException("GeoIpComponent is unavailable.");
        }
        return geoIpService.getAsn(ipAddress);
    }
}