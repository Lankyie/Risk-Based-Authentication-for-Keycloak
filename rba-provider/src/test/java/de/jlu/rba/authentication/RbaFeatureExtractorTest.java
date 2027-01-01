package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;

import de.jlu.rba.model.feature.FeatureValues;
import jakarta.ws.rs.core.HttpHeaders;

class RbaFeatureExtractorTest {

    final RbaFeatureExtractor extractor = new RbaFeatureExtractor();

    @Test
    void testNormalizeIpAddress_StandardIpv4() {
        assertEquals("192.168.1.50", extractor.normalizeIpAddress("192.168.1.50"));
    }

    @Test
    void testNormalizeIpAddress_ValidIpv6() {
        assertEquals("2001:db8:0:0:0:0:0:1", extractor.normalizeIpAddress("2001:db8::1"));
    }

    @Test
    void testNormalizeIpAddress_D12_V4MappedV6() {
        assertEquals("192.0.2.1", extractor.normalizeIpAddress("::ffff:192.0.2.1"));
    }

    @Test
    void testNormalizeIpAddress_D12_BracketedIpv6() {
        assertEquals("0:0:0:0:0:0:0:1", extractor.normalizeIpAddress("[::1]"));
    }

    @Test
    void testNormalizeIpAddress_D12_PaddedIpv4() {
        assertEquals("192.168.1.1", extractor.normalizeIpAddress("192.168.001.001"));
    }

    @Test
    void testNormalizeIpAddress_D12_FullIpv6() {
        assertEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("1:2:3:4:5:6:7::8"));
    }

    @Test
    void testNormalizeIpAddress_D12_Ipv6WithZoneId() {
        assertEquals("fe80:0:0:0:0:0:0:1", extractor.normalizeIpAddress("fe80::1%eth0"));
    }

    @Test
    void testNormalizeIpAddress_NullOrEmpty() {
        assertEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress(null));
        assertEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("   "));
    }

    @Test
    void testNormalizeIpAddress_InvalidIpOrDomain() {
        assertEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("invalid-ip"));
        assertEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("evil.example.com"));
        assertEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("999.999.999.999"));
    }

    @Test
    void testNormalizeIpAddress_DirectCheck() {
        assertNotEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("127.0.0.1"));
        assertNotEquals(FeatureValues.UNRESOLVED, extractor.normalizeIpAddress("::1"));
    }

    @Test
    void testExtractUserAgent_ValidHeaderPresent() {
        KeycloakSession sessionMock = mock(KeycloakSession.class);
        KeycloakContext contextMock = mock(KeycloakContext.class);
        HttpRequest requestMock = mock(HttpRequest.class);
        HttpHeaders headersMock = mock(HttpHeaders.class);

        when(sessionMock.getContext()).thenReturn(contextMock);
        when(contextMock.getHttpRequest()).thenReturn(requestMock);
        when(requestMock.getHttpHeaders()).thenReturn(headersMock);
        when(headersMock.getRequestHeader("User-Agent"))
                .thenReturn(List.of("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"));

        String result = extractor.extractUserAgent(sessionMock);
        assertEquals("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", result);
    }

    @Test
    void testExtractUserAgent_SessionOrContextNull() {
        assertEquals(FeatureValues.UNRESOLVED, extractor.extractUserAgent(null));

        KeycloakSession sessionMock = mock(KeycloakSession.class);
        when(sessionMock.getContext()).thenReturn(null);
        assertEquals(FeatureValues.UNRESOLVED, extractor.extractUserAgent(sessionMock));
    }

    @Test
    void testExtractUserAgent_HeaderMissingOrEmpty() {
        KeycloakSession sessionMock = mock(KeycloakSession.class);
        KeycloakContext contextMock = mock(KeycloakContext.class);
        HttpRequest requestMock = mock(HttpRequest.class);
        HttpHeaders headersMock = mock(HttpHeaders.class);

        when(sessionMock.getContext()).thenReturn(contextMock);
        when(contextMock.getHttpRequest()).thenReturn(requestMock);
        when(requestMock.getHttpHeaders()).thenReturn(headersMock);
        when(headersMock.getRequestHeader("User-Agent")).thenReturn(null);

        assertEquals(FeatureValues.UNRESOLVED, extractor.extractUserAgent(sessionMock));
    }

    @Test
    void testUserAgentOrSentinel_ValidString() {
        String result = extractor.userAgentOrSentinel("Mozilla/5.0");
        assertEquals("Mozilla/5.0", result);
    }

    @Test
    void testUserAgentOrSentinel_BlankString() {
        assertEquals(FeatureValues.UNRESOLVED, extractor.userAgentOrSentinel("   "));
        assertEquals(FeatureValues.UNRESOLVED, extractor.userAgentOrSentinel((String) null));
    }
}