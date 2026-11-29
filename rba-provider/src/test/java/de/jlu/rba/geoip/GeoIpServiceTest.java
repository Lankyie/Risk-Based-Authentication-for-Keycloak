package de.jlu.rba.geoip;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.net.InetAddress;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.exception.AddressNotFoundException;
import com.maxmind.geoip2.exception.GeoIp2Exception;
import com.maxmind.geoip2.model.AsnResponse;
import com.maxmind.geoip2.model.CountryResponse;
import com.maxmind.geoip2.record.Country;

import de.jlu.rba.model.feature.FeatureValues;

class GeoIpServiceTest {

    private DatabaseReader countryReader;
    private DatabaseReader asnReader;
    private GeoIpService geoIpService;

    @BeforeEach
    void setUp() {
        countryReader = mock(DatabaseReader.class);
        asnReader = mock(DatabaseReader.class);
        geoIpService = new GeoIpService(countryReader, asnReader);
    }

    @Test
    void constructorShouldThrowExceptionWhenCountryReaderIsNull() {
        assertThrows(IllegalArgumentException.class, () -> new GeoIpService(null, asnReader));
    }

    @Test
    void constructorShouldThrowExceptionWhenAsnReaderIsNull() {
        assertThrows(IllegalArgumentException.class, () -> new GeoIpService(countryReader, null));
    }

    @Test
    void getCountryCodeShouldReturnUnresolvedWhenIpIsNull() throws Exception {
        assertEquals(FeatureValues.UNRESOLVED, geoIpService.getCountryCode(null));
    }

    @Test
    void getCountryCodeShouldReturnUnresolvedOnAddressNotFoundException() throws Exception {
        InetAddress ip = InetAddress.getByName("127.0.0.1");
        when(countryReader.country(ip)).thenThrow(new AddressNotFoundException("IP not found"));

        assertEquals(FeatureValues.UNRESOLVED, geoIpService.getCountryCode(ip));
    }

    @Test
    void getCountryCodeShouldFailLoudlyOnIOException() throws Exception {
        InetAddress ip = InetAddress.getByName("192.168.1.1");
        when(countryReader.country(ip)).thenThrow(new IOException("Database read failure"));

        assertThrows(IOException.class, () -> geoIpService.getCountryCode(ip));
    }

    @Test
    void getCountryCodeShouldFailLoudlyOnGeoIp2Exception() throws Exception {
        InetAddress ip = InetAddress.getByName("192.168.1.1");
        when(countryReader.country(ip)).thenThrow(new GeoIp2Exception("Corrupted database file format"));

        assertThrows(GeoIp2Exception.class, () -> geoIpService.getCountryCode(ip));
    }

    @Test
    void getCountryCodeShouldReturnIsoCodeOnSuccess() throws Exception {
        InetAddress ip = InetAddress.getByName("8.8.8.8");
        CountryResponse response = mock(CountryResponse.class);
        Country country = mock(Country.class);

        when(countryReader.country(ip)).thenReturn(response);
        when(response.getCountry()).thenReturn(country);
        when(country.getIsoCode()).thenReturn("US");

        assertEquals("US", geoIpService.getCountryCode(ip));
    }

    @Test
    void getAsnShouldReturnUnresolvedWhenIpIsNull() throws Exception {
        assertEquals(FeatureValues.UNRESOLVED, geoIpService.getAsn(null));
    }

    @Test
    void getAsnShouldReturnUnresolvedOnAddressNotFoundException() throws Exception {
        InetAddress ip = InetAddress.getByName("127.0.0.1");
        when(asnReader.asn(ip)).thenThrow(new AddressNotFoundException("ASN not found"));

        assertEquals(FeatureValues.UNRESOLVED, geoIpService.getAsn(ip));
    }

    @Test
    void getAsnShouldFailLoudlyOnIOException() throws Exception {
        InetAddress ip = InetAddress.getByName("192.168.1.1");
        when(asnReader.asn(ip)).thenThrow(new IOException("ASN DB read error"));

        assertThrows(IOException.class, () -> geoIpService.getAsn(ip));
    }

    @Test
    void getAsnShouldFailLoudlyOnGeoIp2Exception() throws Exception {
        InetAddress ip = InetAddress.getByName("192.168.1.1");
        when(asnReader.asn(ip)).thenThrow(new GeoIp2Exception("Corrupted ASN table structure"));

        assertThrows(GeoIp2Exception.class, () -> geoIpService.getAsn(ip));
    }

    @Test
    void getAsnShouldReturnFormattedAsnOnSuccess() throws Exception {
        InetAddress ip = InetAddress.getByName("8.8.8.8");
        AsnResponse response = mock(AsnResponse.class);

        when(asnReader.asn(ip)).thenReturn(response);
        when(response.getAutonomousSystemNumber()).thenReturn(15169L);

        assertEquals("15169", geoIpService.getAsn(ip));
    }

    @Test
    void closeShouldCloseBothReaders() throws Exception {
        geoIpService.close();
        verify(countryReader).close();
        verify(asnReader).close();
    }
}