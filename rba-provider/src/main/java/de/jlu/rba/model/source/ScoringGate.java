package de.jlu.rba.model.source;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class ScoringGate {
    private final List<SystemicFailure> failures = new ArrayList<>();

    public void record(RiskSource source, String reason) {
        failures.add(new SystemicFailure(source, reason));
    }

    public boolean canScore() {
        return failures.isEmpty();
    }

    public List<SystemicFailure> getFailures() {
        return Collections.unmodifiableList(failures);
    }
}
