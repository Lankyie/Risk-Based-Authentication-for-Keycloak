package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.IpAddressNormalizer;

class RttRateLimiterTest {

    private static final long SECOND = 1_000_000_000L;

    @Test
    void allowsExactlyCapacityRequestsInitially() {
        RttRateLimiter limiter = new RttRateLimiter(100, 3.0, 60.0);

        assertTrue(limiter.tryAcquire("key", 0));
        assertTrue(limiter.tryAcquire("key", 0));
        assertTrue(limiter.tryAcquire("key", 0));
        assertFalse(limiter.tryAcquire("key", 0));
    }

    @Test
    void allowsAnotherRequestAfterOneTokenHasBeenRefilled() {
        RttRateLimiter limiter = new RttRateLimiter(100, 2.0, 60.0);

        assertTrue(limiter.tryAcquire("key", 0));
        assertTrue(limiter.tryAcquire("key", 0));
        assertFalse(limiter.tryAcquire("key", 0));

        assertFalse(limiter.tryAcquire("key", SECOND - 1));
        assertTrue(limiter.tryAcquire("key", SECOND));
        assertFalse(limiter.tryAcquire("key", SECOND));
    }

    @Test
    void differentKeysHaveIndependentBuckets() {
        RttRateLimiter limiter = new RttRateLimiter(100, 1.0, 60.0);

        assertTrue(limiter.tryAcquire("first", 0));
        assertFalse(limiter.tryAcquire("first", 0));

        assertTrue(limiter.tryAcquire("second", 0));
        assertFalse(limiter.tryAcquire("second", 0));
    }

    @Test
    void ipv6AddressesInSame64PrefixShareBucket() {
        // Kapazität 1, damit der Eimer beim ersten Zugriff sofort leer ist
        RttRateLimiter limiter = new RttRateLimiter(1, 1.0, 60.0);

        String first = RttRateLimitKey.fromIp("2001:db8:1:2::1");
        String second = RttRateLimitKey.fromIp("2001:db8:1:2::abcd");

        assertEquals(first, second);

        assertTrue(limiter.tryAcquire(first, 0));
        assertFalse(limiter.tryAcquire(second, 0));
    }

    @Test
    void ipv6AddressesInDifferent64PrefixesHaveIndependentBuckets() {
        RttRateLimiter limiter = new RttRateLimiter(100, 1.0, 60.0);

        String first = RttRateLimitKey.fromIp("2001:db8:1:2::1");
        String second = RttRateLimitKey.fromIp("2001:db8:1:3::1");

        assertTrue(limiter.tryAcquire(first, 0));
        assertTrue(limiter.tryAcquire(second, 0));
    }

    @Test
    void differentIpv4AddressesHaveDifferentKeys() {
        String first = RttRateLimitKey.fromIp(
                IpAddressNormalizer.normalize("192.0.2.1"));

        String second = RttRateLimitKey.fromIp(
                IpAddressNormalizer.normalize("192.0.2.2"));

        assertNotEquals(first, second);
    }

    @Test
    void ipv4MappedIpv6UsesSameKeyAsIpv4() {
        String ipv4 = RttRateLimitKey.fromIp(
                IpAddressNormalizer.normalize("1.2.3.4"));

        String mappedIpv6 = RttRateLimitKey.fromIp(
                IpAddressNormalizer.normalize("::ffff:1.2.3.4"));

        assertEquals(ipv4, mappedIpv6);
    }

    @Test
    void mapNeverExceedsConfiguredMaximumEntries() {
        int maxEntries = 128;
        int distinctKeys = 100_000;

        RttRateLimiter limiter = new RttRateLimiter(maxEntries, 1.0, 60.0);

        for (int i = 0; i < distinctKeys; i++) {
            assertTrue(limiter.tryAcquire("key-" + i, i));
        }

        assertEquals(maxEntries, limiter.size());
    }

    @Test
    void evictedKeyGetsNewFullBucketWhenItReturns() {
        RttRateLimiter limiter = new RttRateLimiter(2, 1.0, 60.0);

        assertTrue(limiter.tryAcquire("first", 0));
        assertFalse(limiter.tryAcquire("first", 0));

        assertTrue(limiter.tryAcquire("second", 0));
        assertTrue(limiter.tryAcquire("third", 0));

        assertEquals(2, limiter.size());

        assertTrue(limiter.tryAcquire("first", 0));
        assertEquals(2, limiter.size());
    }
}