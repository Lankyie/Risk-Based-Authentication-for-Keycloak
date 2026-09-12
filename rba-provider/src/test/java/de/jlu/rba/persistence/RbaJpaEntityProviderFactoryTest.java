package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.Field;
import java.time.Duration;

import org.junit.jupiter.api.Test;

import de.jlu.rba.TestConfigScope;

class RbaJpaEntityProviderFactoryTest {

    private static final String LOOKBACK_DAYS = "lookback-days";
    private static final String REBUILD_INTERVAL_MINUTES = "rebuild-interval-minutes";

    @Test
    void usesDefaultLookbackAndRebuildInterval() throws Exception {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        factory.init(new TestConfigScope());

        assertEquals(
                1780,
                getInt(factory, "lookbackDays"));

        assertEquals(
                Duration.ofMinutes(24 * 60).toMillis(),
                getLong(factory, "rebuildIntervalMs"));
    }

    @Test
    void acceptsPositiveLookbackDays() throws Exception {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        factory.init(new TestConfigScope()
                .withInt(LOOKBACK_DAYS, 1));

        assertEquals(1, getInt(factory, "lookbackDays"));
    }

    @Test
    void rejectsZeroLookbackDays() {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> factory.init(new TestConfigScope()
                        .withInt(LOOKBACK_DAYS, 0)));

        assertEquals(
                "RBA: lookback-days must be positive, got 0",
                exception.getMessage());
    }

    @Test
    void rejectsNegativeLookbackDays() {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> factory.init(new TestConfigScope()
                        .withInt(LOOKBACK_DAYS, -1)));

        assertEquals(
                "RBA: lookback-days must be positive, got -1",
                exception.getMessage());
    }

    @Test
    void acceptsPositiveRebuildInterval() throws Exception {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        factory.init(new TestConfigScope()
                .withInt(REBUILD_INTERVAL_MINUTES, 1));

        assertEquals(
                Duration.ofMinutes(1).toMillis(),
                getLong(factory, "rebuildIntervalMs"));
    }

    @Test
    void rejectsZeroRebuildInterval() {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> factory.init(new TestConfigScope()
                        .withInt(REBUILD_INTERVAL_MINUTES, 0)));

        assertEquals(
                "RBA: rebuild-interval-minutes must be positive got 0",
                exception.getMessage());
    }

    @Test
    void rejectsNegativeRebuildInterval() {
        RbaJpaEntityProviderFactory factory = new RbaJpaEntityProviderFactory();

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> factory.init(new TestConfigScope()
                        .withInt(REBUILD_INTERVAL_MINUTES, -1)));

        assertEquals(
                "RBA: rebuild-interval-minutes must be positive got -1",
                exception.getMessage());
    }

    private static int getInt(
            RbaJpaEntityProviderFactory factory,
            String fieldName) throws Exception {

        Field field = RbaJpaEntityProviderFactory.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.getInt(factory);
    }

    private static long getLong(
            RbaJpaEntityProviderFactory factory,
            String fieldName) throws Exception {

        Field field = RbaJpaEntityProviderFactory.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.getLong(factory);
    }
}