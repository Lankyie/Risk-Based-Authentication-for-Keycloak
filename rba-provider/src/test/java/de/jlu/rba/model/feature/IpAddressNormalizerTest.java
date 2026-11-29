package de.jlu.rba.model.feature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;

import org.junit.jupiter.api.Test;

class IpAddressNormalizerTest {

    @Test
    void normalizesIpv4Address() {
        assertEquals(
                "192.0.2.1",
                IpAddressNormalizer.normalize("192.0.2.1"));
    }

    @Test
    void trimsIpv4Address() {
        assertEquals(
                "192.0.2.1",
                IpAddressNormalizer.normalize("  192.0.2.1  "));
    }

    @Test
    void normalizesCompressedIpv6Address() {
        assertEquals(
                "2001:db8:0:0:0:0:0:1",
                IpAddressNormalizer.normalize("2001:db8::1"));
    }

    @Test
    void normalizesExpandedIpv6Address() {
        assertEquals(
                "2001:db8:0:0:0:0:0:1",
                IpAddressNormalizer.normalize("2001:db8:0:0:0:0:0:1"));
    }

    @Test
    void normalizesBracketedIpv6Address() {
        assertEquals(
                "2001:db8:0:0:0:0:0:1",
                IpAddressNormalizer.normalize("[2001:db8::1]"));
    }

    @Test
    void removesIpv6ZoneIdentifier() {
        assertEquals(
                "fe80:0:0:0:0:0:0:1",
                IpAddressNormalizer.normalize("fe80::1%eth0"));
    }

    @Test
    void returnsUnresolvedForNull() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize(null));
    }

    @Test
    void returnsUnresolvedForEmptyAddress() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize(""));
    }

    @Test
    void returnsUnresolvedForWhitespace() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("   "));
    }

    @Test
    void rejectsHostnameWithoutDnsResolution() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("example.com"));
    }

    @Test
    void rejectsUnknownForwardedAddress() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("unknown"));
    }

    @Test
    void rejectsObfuscatedForwardedAddress() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("_hidden"));
    }

    @Test
    void rejectsForwardedAddressList() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("192.0.2.1, 198.51.100.1"));
    }

    @Test
    void rejectsInvalidIpv4Address() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("192.0.2.256"));
    }

    @Test
    void rejectsIpv4AddressWithMissingOctet() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("192.0.2"));
    }

    @Test
    void rejectsIpv4AddressWithTooManyOctets() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("192.0.2.1.5"));
    }

    @Test
    void rejectsInvalidIpv6Address() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("2001:db8:::1"));
    }

    @Test
    void rejectsAddressWithUnsupportedCharacters() {
        assertEquals(
                FeatureValues.UNRESOLVED,
                IpAddressNormalizer.normalize("192.0.2.1/24"));
    }

    @Test
    void resolvedAddressIsRecognizedAsResolved() {
        assertTrue(IpAddressNormalizer.isResolved(
                IpAddressNormalizer.normalize("192.0.2.1")));
    }

    @Test
    void unresolvedAddressIsNotRecognizedAsResolved() {
        assertFalse(IpAddressNormalizer.isResolved(
                IpAddressNormalizer.normalize("unknown")));
    }

    @Test
    void unresolvedSentinelIsNotRecognizedAsResolved() {
        assertFalse(IpAddressNormalizer.isResolved(
                FeatureValues.UNRESOLVED));
    }

    @Test
    void nullIsNotRecognizedAsResolved() {
        assertFalse(IpAddressNormalizer.isResolved(null));
    }

    @Test
    void utilityClassIsFinal() {
        assertTrue(Modifier.isFinal(
                IpAddressNormalizer.class.getModifiers()));
    }

    @Test
    void utilityClassHasPrivateConstructor() throws Exception {
        Constructor<?> constructor = IpAddressNormalizer.class.getDeclaredConstructor();

        assertTrue(Modifier.isPrivate(constructor.getModifiers()));
    }
}