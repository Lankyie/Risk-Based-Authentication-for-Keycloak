package de.jlu.rba.model.feature;

import java.util.Collections;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

public final class RttBucket {

    private static final NavigableMap<Integer, String> RTT_BUCKETS = createBuckets();

    private RttBucket() {
    }

    public static String of (int rttMs) {
        if (rttMs <= 0) {
            throw new IllegalArgumentException("RTT must not be 0 or lower: " + rttMs); 
        }

        Map.Entry<Integer, String> bucket = RTT_BUCKETS.floorEntry(rttMs);
        return bucket.getValue();
    }

    private static NavigableMap<Integer, String> createBuckets() {
        NavigableMap<Integer, String> buckets = new TreeMap<>();
        buckets.put(1, "0");
        buckets.put(25, "25");
        buckets.put(50, "50");
        buckets.put(100, "100");
        buckets.put(200, "200");
        buckets.put(400, "400");
        buckets.put(800, "800");
        return Collections.unmodifiableNavigableMap(buckets);
    }
}