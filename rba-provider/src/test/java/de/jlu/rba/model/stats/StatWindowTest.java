package de.jlu.rba.model.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;

class StatWindowTest {

    @Test
    void acceptsValidWindowBounds() {
        Instant start = Instant.ofEpochMilli(1_000L);
        Instant end = Instant.ofEpochMilli(2_000L);

        StatWindow window = new StatWindow(start, end);

        assertEquals(start, window.start());
        assertEquals(end, window.end());
    }

    @Test
    void rejectsStartAfterEnd() {
        Instant start = Instant.ofEpochMilli(2_000L);
        Instant end = Instant.ofEpochMilli(1_000L);

        assertThrows(IllegalArgumentException.class, () -> new StatWindow(start, end));
    }

    @Test
    void rejectsNullBounds() {
        Instant instant = Instant.ofEpochMilli(1_000L);

        assertThrows(NullPointerException.class, () -> new StatWindow(null, instant));
        assertThrows(NullPointerException.class, () -> new StatWindow(instant, null));
    }
}