package de.jlu.rba.geoIp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.net.InetAddress;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.model.RiskSource;

class GeoIpComponentTest {

    private GeoIpService geoIpService;

    @BeforeEach
    void setUp() {
        geoIpService = mock(GeoIpService.class);
    }

    @Test
    void shouldReportUnavailableWhenServiceIsNull() {
        GeoIpComponent component = new GeoIpComponent(null, true);
        assertFalse(component.isAvailable());
    }

    @Test
    void shouldReportUnavailableWhenIsAvailableIsFalse() {
        GeoIpComponent component = new GeoIpComponent(geoIpService, false);
        assertFalse(component.isAvailable());
    }

    @Test
    void shouldReportAvailableWhenServiceIsProvidedAndAvailableIsTrue() {
        GeoIpComponent component = new GeoIpComponent(geoIpService, true);
        assertTrue(component.isAvailable());
    }

    @Test
    void shouldReturnCorrectRiskSource() {
        GeoIpComponent component = new GeoIpComponent(geoIpService, true);
        assertEquals(RiskSource.GEOIP, component.source());
    }

    @Test
    void getCountryCodeShouldThrowExceptionWithoutCallingServiceWhenUnavailable() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, false);
        InetAddress ip = InetAddress.getByName("8.8.8.8");

        assertThrows(IllegalStateException.class, () -> component.getCountryCode(ip));
        verify(geoIpService, never()).getCountryCode(ip);
    }

    @Test
    void getAsnShouldThrowExceptionWithoutCallingServiceWhenUnavailable() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, false);
        InetAddress ip = InetAddress.getByName("8.8.8.8");

        assertThrows(IllegalStateException.class, () -> component.getAsn(ip));
        verify(geoIpService, never()).getAsn(ip);
    }

    @Test
    void getCountryCodeShouldPropagateRuntimeErrorLoudlyWhenServiceFails() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, true);
        InetAddress ip = InetAddress.getByName("1.1.1.1");
        when(geoIpService.getCountryCode(ip)).thenThrow(new IOException("Database stream interrupted"));

        assertThrows(IOException.class, () -> component.getCountryCode(ip));
    }

    @Test
    void getAsnShouldPropagateRuntimeErrorLoudlyWhenServiceFails() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, true);
        InetAddress ip = InetAddress.getByName("1.1.1.1");
        when(geoIpService.getAsn(ip)).thenThrow(new GeoIp2Exception("Malformed DB binary header"));

        assertThrows(GeoIp2Exception.class, () -> component.getAsn(ip));
    }

    @Test
    void getCountryCodeShouldReturnIsoCodeWhenServiceSucceeds() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, true);
        InetAddress ip = InetAddress.getByName("8.8.8.8");
        when(geoIpService.getCountryCode(ip)).thenReturn("US");

        assertEquals("US", component.getCountryCode(ip));
    }

    @Test
    void getAsnShouldReturnAsnWhenServiceSucceeds() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, true);
        InetAddress ip = InetAddress.getByName("8.8.8.8");
        when(geoIpService.getAsn(ip)).thenReturn("15169");
        assertEquals("15169", component.getAsn(ip));
    }
}