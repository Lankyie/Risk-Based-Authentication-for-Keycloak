package de.jlu.rba.geoip;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;

import org.jboss.logging.Logger;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.model.source.RiskSource;
import de.jlu.rba.model.source.RiskSourceComponent;

public class GeoIpComponent implements RiskSourceComponent {

    private static final Logger logger = Logger.getLogger(GeoIpComponent.class);

    private final File countryFile;
    private final File asnFile;

    private volatile GeoIpService geoIpService;
    private volatile long countryMtime;
    private volatile long asnMtime;

    public GeoIpComponent(GeoIpService geoIpService, File countryFile, File asnFile) {
        this.geoIpService = geoIpService;
        this.countryFile = countryFile;
        this.asnFile = asnFile;
        this.countryMtime = countryFile == null ? 0L : countryFile.lastModified();
        this.asnMtime = asnFile == null ? 0L : asnFile.lastModified();
    }

    @Override
    public boolean isAvailable() {
        return geoIpService != null;
    }

    @Override
    public RiskSource source() {
        return RiskSource.GEOIP;
    }

    public String getCountryCode(InetAddress ipAddress) throws IOException, GeoIp2Exception {
        return current().getCountryCode(ipAddress);
    }

    public String getAsn(InetAddress ipAddress) throws IOException, GeoIp2Exception {
        return current().getAsn(ipAddress);
    }

    public void reloadIfChanged() {
        if (countryFile == null || asnFile == null) {
            return;
        }

        long newCountryMtime = countryFile.lastModified();
        long newAsnMtime = asnFile.lastModified();

        if (newCountryMtime == countryMtime && newAsnMtime == asnMtime) {
            return;
        }

        try {
            geoIpService = GeoIpService.open(countryFile, asnFile);
            countryMtime = newCountryMtime;
            asnMtime = newAsnMtime;
            logger.info("RBA GeoIP databases reloaded.");
        } catch (IOException | RuntimeException e) {
            logger.error("RBA GeoIP reload failed, keeping previous databases.", e);
        }
    }

    public void close() {
        GeoIpService service = geoIpService;
        if (service != null) {
            service.close();
        }
    }

    private GeoIpService current() {
        GeoIpService service = geoIpService;
        if (service == null) {
            throw new IllegalStateException("GeoIpComponent is unavailable.");
        }
        return service;
    }
}