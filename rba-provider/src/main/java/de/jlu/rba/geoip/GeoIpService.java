package de.jlu.rba.geoip;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;

import org.jboss.logging.Logger;

import com.maxmind.db.Reader;
import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.exception.AddressNotFoundException;
import com.maxmind.geoip2.exception.GeoIp2Exception;
import com.maxmind.geoip2.model.AsnResponse;
import com.maxmind.geoip2.model.CountryResponse;

import de.jlu.rba.model.feature.FeatureValues;

public class GeoIpService implements AutoCloseable {
    private static final Logger logger = Logger.getLogger(GeoIpService.class);

    private final DatabaseReader countryReader;
    private final DatabaseReader asnReader;

    public GeoIpService(DatabaseReader countryReader, DatabaseReader asnReader) {
        if (countryReader == null || asnReader == null) {
            throw new IllegalArgumentException("Both countryReader and asnReader must not be null.");
        }
        this.countryReader = countryReader;
        this.asnReader = asnReader;
    }

    public static GeoIpService open(File countryDbFile, File asnDbFile) throws IOException {
        DatabaseReader countryReader = null;
        DatabaseReader asnReader = null;

        try {
            countryReader = new DatabaseReader.Builder(countryDbFile).fileMode(Reader.FileMode.MEMORY).build();
            asnReader = new DatabaseReader.Builder(asnDbFile).fileMode(Reader.FileMode.MEMORY).build();
            GeoIpService service = new GeoIpService(countryReader, asnReader);
            countryReader = null;
            asnReader = null;
            return service;
        } finally {
            closeQuietly(countryReader);
            closeQuietly(asnReader);
        }
    }

    public static void closeQuietly(DatabaseReader reader) {
        if (reader != null) {
            try {
                reader.close();
            } catch (IOException e) {
                logger.debug("RBA GeoIP failed to close Databasereader during cleanup.", e);
            }
        }
    }

    public String getCountryCode(InetAddress ipAddress) throws IOException, GeoIp2Exception {
        if (ipAddress == null) {
            return FeatureValues.UNRESOLVED;
        }
        try {
            CountryResponse response = countryReader.country(ipAddress);
            if (response.getCountry() != null && response.getCountry().getIsoCode() != null) {
                return response.getCountry().getIsoCode();
            }
        } catch (AddressNotFoundException e) {
            return FeatureValues.UNRESOLVED;
        }
        return FeatureValues.UNRESOLVED;
    }

    public String getAsn(InetAddress ipAddress) throws IOException, GeoIp2Exception {
        if (ipAddress == null) {
            return FeatureValues.UNRESOLVED;
        }
        try {
            AsnResponse response = asnReader.asn(ipAddress);
            if (response.getAutonomousSystemNumber() != null) {
                return String.valueOf(response.getAutonomousSystemNumber());
            }
        } catch (AddressNotFoundException e) {
            return FeatureValues.UNRESOLVED;
        }
        return FeatureValues.UNRESOLVED;
    }

    @Override
    public void close() {
        try {
            if (countryReader != null) {
                countryReader.close();
            }
            if (asnReader != null) {
                asnReader.close();
            }
        } catch (IOException e) {
            logger.debug("RBA GeoIP error while closing database readers", e);
        }
    }
}