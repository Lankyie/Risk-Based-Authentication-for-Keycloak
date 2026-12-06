package de.jlu.rba.model.stats;

import java.time.Instant;
import java.util.Objects;

public record StatWindow(Instant start, Instant end) {

    public StatWindow {
        Objects.requireNonNull(start, "Window start must not be null.");
        Objects.requireNonNull(end, "Window end must not be null.");
        if (start.isAfter(end)) {
            throw new IllegalArgumentException("Window start (" + start + ") must not be after window end (" + end + ").");
        }
    }
}
