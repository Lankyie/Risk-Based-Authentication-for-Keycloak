package de.jlu.rba.authentication;

import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import de.jlu.rba.authentication.StepSettingsResolver.ResolvedStep;

final class StepObservationTracker {

    enum Observation {
        NEW,
        CHANGED,
        UNCHANGED
    }

    private final ConcurrentMap<String, ResolvedStep> lastSeenByExecution = new ConcurrentHashMap<>();

    Observation observe(String executionId, ResolvedStep step) {
        Objects.requireNonNull(executionId, "executionId must not be null");
        Objects.requireNonNull(step, "step must not be null");

        ResolvedStep previous = lastSeenByExecution.put(executionId, step);
        if (previous == null) {
            return Observation.NEW;
        }
        return previous.equals(step) ? Observation.UNCHANGED : Observation.CHANGED;
    }
}
