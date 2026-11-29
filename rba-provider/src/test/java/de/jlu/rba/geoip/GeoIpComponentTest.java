package de.jlu.rba.geoip;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.model.source.RiskSource;

class GeoIpComponentTest {

    private static final String COUNTRY_TEST_IP = "81.2.69.160";

    @TempDir
    File tempDir;

    private GeoIpService geoIpService;

    @BeforeEach
    void setUp() {
        geoIpService = mock(GeoIpService.class);
    }

    @Test
    void reportsUnavailableWhenServiceIsNull() {
        assertFalse(new GeoIpComponent(null, null, null).isAvailable());
    }

    @Test
    void reportsAvailableWhenServiceIsProvided() {
        assertTrue(new GeoIpComponent(geoIpService, null, null).isAvailable());
    }

    @Test
    void reportsCorrectRiskSource() {
        assertEquals(RiskSource.GEOIP, new GeoIpComponent(geoIpService, null, null).source());
    }

    @Test
    void countryLookupThrowsWithoutCallingServiceWhenUnavailable() throws Exception {
        GeoIpComponent component = new GeoIpComponent(null, null, null);
        InetAddress ip = InetAddress.getByName("8.8.8.8");

        assertThrows(IllegalStateException.class, () -> component.getCountryCode(ip));
        verify(geoIpService, never()).getCountryCode(ip);
    }

    @Test
    void asnLookupThrowsWithoutCallingServiceWhenUnavailable() throws Exception {
        GeoIpComponent component = new GeoIpComponent(null, null, null);
        InetAddress ip = InetAddress.getByName("8.8.8.8");

        assertThrows(IllegalStateException.class, () -> component.getAsn(ip));
        verify(geoIpService, never()).getAsn(ip);
    }

    @Test
    void countryLookupPropagatesIoException() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, null, null);
        InetAddress ip = InetAddress.getByName("1.1.1.1");
        when(geoIpService.getCountryCode(ip)).thenThrow(new IOException("Database stream interrupted"));

        assertThrows(IOException.class, () -> component.getCountryCode(ip));
    }

    @Test
    void asnLookupPropagatesGeoIpException() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, null, null);
        InetAddress ip = InetAddress.getByName("1.1.1.1");
        when(geoIpService.getAsn(ip)).thenThrow(new GeoIp2Exception("Malformed DB binary header"));

        assertThrows(GeoIp2Exception.class, () -> component.getAsn(ip));
    }

    @Test
    void countryLookupReturnsIsoCode() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, null, null);
        InetAddress ip = InetAddress.getByName("8.8.8.8");
        when(geoIpService.getCountryCode(ip)).thenReturn("US");

        assertEquals("US", component.getCountryCode(ip));
    }

    @Test
    void asnLookupReturnsAsn() throws Exception {
        GeoIpComponent component = new GeoIpComponent(geoIpService, null, null);
        InetAddress ip = InetAddress.getByName("8.8.8.8");
        when(geoIpService.getAsn(ip)).thenReturn("15169");

        assertEquals("15169", component.getAsn(ip));
    }

    @Test
    void reloadDoesNothingWhenFilesAreUnknown() {
        GeoIpComponent component = new GeoIpComponent(geoIpService, null, null);

        component.reloadIfChanged();

        assertTrue(component.isAvailable());
    }

    @Test
    void reloadDoesNothingWhenFilesAreUnchanged() throws Exception {
        File countryFile = copyResource("GeoLite2-Country-Test.mmdb", "country.mmdb");
        File asnFile = copyResource("GeoLite2-ASN-Test.mmdb", "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(
                GeoIpService.open(countryFile, asnFile), countryFile, asnFile);

        assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
        component.reloadIfChanged();
        assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
    }

    @Test
    void reloadSwapsServiceWhenFilesChange() throws Exception {
        File countryFile = copyResource("GeoLite2-Country-Test.mmdb", "country.mmdb");
        File asnFile = copyResource("GeoLite2-ASN-Test.mmdb", "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(
                GeoIpService.open(countryFile, asnFile), countryFile, asnFile);

        touch(countryFile);
        component.reloadIfChanged();

        assertTrue(component.isAvailable());
        assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
    }

    @Test
    void reloadKeepsPreviousServiceWhenNewFileIsCorrupt() throws Exception {
        File countryFile = copyResource("GeoLite2-Country-Test.mmdb", "country.mmdb");
        File asnFile = copyResource("GeoLite2-ASN-Test.mmdb", "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(
                GeoIpService.open(countryFile, asnFile), countryFile, asnFile);

        Files.write(asnFile.toPath(), "garbage".getBytes(StandardCharsets.UTF_8));
        touch(asnFile);
        component.reloadIfChanged();

        assertTrue(component.isAvailable());
        assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
    }

    @Test
    void reloadRetriesAfterAFailedAttempt() throws Exception {
        File countryFile = copyResource("GeoLite2-Country-Test.mmdb", "country.mmdb");
        File asnFile = copyResource("GeoLite2-ASN-Test.mmdb", "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(
                GeoIpService.open(countryFile, asnFile), countryFile, asnFile);

        Files.write(asnFile.toPath(), "garbage".getBytes(StandardCharsets.UTF_8));
        touch(asnFile);
        component.reloadIfChanged();

        copyResourceOver("GeoLite2-ASN-Test.mmdb", asnFile);
        touch(asnFile);
        component.reloadIfChanged();

        assertTrue(component.isAvailable());
        assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
    }

    @Test
    void reloadRecoversFromTheUnavailableState() throws Exception {
        File countryFile = new File(tempDir, "country.mmdb");
        File asnFile = new File(tempDir, "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(null, countryFile, asnFile);

        assertFalse(component.isAvailable());

        copyResourceOver("GeoLite2-Country-Test.mmdb", countryFile);
        copyResourceOver("GeoLite2-ASN-Test.mmdb", asnFile);
        component.reloadIfChanged();

        assertTrue(component.isAvailable());
        assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
    }

    @Test
    void lookupsKeepWorkingAcrossAReload() throws Exception {
        File countryFile = copyResource("GeoLite2-Country-Test.mmdb", "country.mmdb");
        File asnFile = copyResource("GeoLite2-ASN-Test.mmdb", "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(
                GeoIpService.open(countryFile, asnFile), countryFile, asnFile);
        InetAddress ip = InetAddress.getByName(COUNTRY_TEST_IP);

        for (int i = 0; i < 5; i++) {
            assertEquals("GB", component.getCountryCode(ip));
            touch(countryFile);
            component.reloadIfChanged();
        }

        assertEquals("GB", component.getCountryCode(ip));
    }

    @Test
    void closeLeavesComponentUnavailableForFurtherLookups() throws Exception {
        File countryFile = copyResource("GeoLite2-Country-Test.mmdb", "country.mmdb");
        File asnFile = copyResource("GeoLite2-ASN-Test.mmdb", "asn.mmdb");
        GeoIpComponent component = new GeoIpComponent(
                GeoIpService.open(countryFile, asnFile), countryFile, asnFile);

        component.close();

        assertTrue(component.isAvailable());
    }

    @Test
    void closeOnUnavailableComponentDoesNotThrow() {
        new GeoIpComponent(null, null, null).close();
    }

    private File copyResource(String resourceName, String targetName) throws IOException {
        File target = new File(tempDir, targetName);
        copyResourceOver(resourceName, target);
        return target;
    }

    private void copyResourceOver(String resourceName, File target) throws IOException {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(resourceName)) {
            Files.copy(in, target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private void touch(File file) {
        file.setLastModified(file.lastModified() + 60_000L);
    }
}