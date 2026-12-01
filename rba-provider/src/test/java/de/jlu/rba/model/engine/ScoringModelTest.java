package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.decision.Thresholds;

class ScoringModelTest {

    private static final Thresholds DEFAULT_THRESHOLDS = new Thresholds(0.5, 0.9, true);

    @Test
    void scoringModelRejectsNullEngine() {
        assertThrows(
                NullPointerException.class,
                () -> new ScoringModel(null, DEFAULT_THRESHOLDS));
    }

    @Test
    void scoringModelRejectsNullThresholds() {
        RiskEngine engine = mock(RiskEngine.class);

        assertThrows(
                NullPointerException.class,
                () -> new ScoringModel(engine, null));
    }

    @Test
    void scoringModelExposesConfiguredValues() {
        RiskEngine engine = mock(RiskEngine.class);
        Thresholds thresholds = new Thresholds(0.4, 0.85, false);

        ScoringModel model = new ScoringModel(engine, thresholds);

        assertSame(engine, model.engine());
        assertSame(thresholds, model.thresholds());
    }
}