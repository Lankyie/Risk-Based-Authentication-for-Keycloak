package de.jlu.rba.rtt;

import java.util.LinkedHashMap;
import java.util.Map;

public class RttRateLimiter {

    private final Map<String, Bucket> buckets;
    private final Object lock = new Object();

    private final int maxEntries;
    private final double capacity;
    private final double refillTokensPerNano;

    public RttRateLimiter(int maxEntries, double capacity, double refillTokensPerMinute) {
        if (maxEntries < 1) {
            throw new IllegalArgumentException("RBA: rate-limit max-entries must be positive.");
        }
        if (!Double.isFinite(capacity) || capacity < 1.0) {
            throw new IllegalArgumentException("RBA: rate-limit capacity must at least be 1.");
        }
        if (!Double.isFinite(refillTokensPerMinute) || refillTokensPerMinute <= 0.0) {
            throw new IllegalArgumentException("RBA: rate-limit refill rate must be positive.");
        }

        this.maxEntries = maxEntries;
        this.capacity = capacity;
        this.refillTokensPerNano = refillTokensPerMinute / RttConstants.NANOS_PER_MINUTE;

        this.buckets = new LinkedHashMap<>(16, 0.75f, true) {

            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
                return size() > RttRateLimiter.this.maxEntries;
            }
        };
    }

    public boolean tryAcquire(String key) {
        return tryAcquire(key, System.nanoTime());
    }

    boolean tryAcquire(String key, long nowNano) {
        if (key == null || key.isBlank()) {
            throw new IllegalArgumentException("RBA: rate-limit key must not be blank.");
        }

        synchronized (lock) {
            Bucket bucket = buckets.get(key);

            if (bucket == null) {
                bucket = new Bucket(capacity, nowNano);
                buckets.put(key, bucket);
            } else {
                long elapsed = Math.max(0L, nowNano - bucket.lastNano);

                bucket.tokens = Math.min(capacity, bucket.tokens + elapsed * refillTokensPerNano);
                bucket.lastNano = nowNano;
            }

            if (bucket.tokens < 1.0) {
                return false;
            }

            bucket.tokens -= 1.0;
            return true;
        }
    }

    private static final class Bucket {

        private double tokens;
        private long lastNano;

        private Bucket(double tokens, long lastNano) {
            this.tokens = tokens;
            this.lastNano = lastNano;
        }
    }

    int size() {
        synchronized (lock) {
            return buckets.size();
        }
    }
}
