package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.RttBucket;

class RttBucketTest {

    @Test
    void zeroMillisecondsIsRejected() {
        assertThrows(
                IllegalArgumentException.class,
                () -> RttBucket.of(0));
    }

    @Test
    void twentyFourMillisecondsMapsToZeroBucket() {
        assertEquals("0", RttBucket.of(24));
    }

    @Test
    void twentyFiveMillisecondsMapsToTwentyFiveBucket() {
        assertEquals("25", RttBucket.of(25));
    }

    @Test
    void fortyNineMillisecondsMapsToTwentyFiveBucket() {
        assertEquals("25", RttBucket.of(49));
    }

    @Test
    void fiftyMillisecondsMapsToFiftyBucket() {
        assertEquals("50", RttBucket.of(50));
    }

    @Test
    void ninetyNineMillisecondsMapsToFiftyBucket() {
        assertEquals("50", RttBucket.of(99));
    }

    @Test
    void oneHundredMillisecondsMapsToOneHundredBucket() {
        assertEquals("100", RttBucket.of(100));
    }

    @Test
    void oneHundredNinetyNineMillisecondsMapsToOneHundredBucket() {
        assertEquals("100", RttBucket.of(199));
    }

    @Test
    void twoHundredMillisecondsMapsToTwoHundredBucket() {
        assertEquals("200", RttBucket.of(200));
    }

    @Test
    void threeHundredNinetyNineMillisecondsMapsToTwoHundredBucket() {
        assertEquals("200", RttBucket.of(399));
    }

    @Test
    void fourHundredMillisecondsMapsToFourHundredBucket() {
        assertEquals("400", RttBucket.of(400));
    }

    @Test
    void sevenHundredNinetyNineMillisecondsMapsToFourHundredBucket() {
        assertEquals("400", RttBucket.of(799));
    }

    @Test
    void eightHundredMillisecondsMapsToEightHundredBucket() {
        assertEquals("800", RttBucket.of(800));
    }

    @Test
    void valuesAboveEightHundredMillisecondsMapToEightHundredBucket() {
        assertEquals("800", RttBucket.of(801));
        assertEquals("800", RttBucket.of(1600));
    }

    @Test
    void negativeRttIsRejected() {
        assertThrows(
                IllegalArgumentException.class,
                () -> RttBucket.of(-1));
    }
}