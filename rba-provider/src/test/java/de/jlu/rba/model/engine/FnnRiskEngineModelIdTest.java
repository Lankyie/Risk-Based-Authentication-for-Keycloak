package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class FnnRiskEngineModelIdTest {

    @Test
    void modelIdContainsNameAndSha256OfLoadedArtifact() {
        FnnModel model = FnnModelLoader.loadDefault();
        FnnRiskEngine engine = new FnnRiskEngine(model);

        assertEquals(
                "FNN " + model.name() + "@" + model.sourceSha256(),
                engine.modelId());

        assertTrue(engine.modelId().contains(
                "92ed6e94f780782a5486866d32a997fd8a591f078043931bda04aad4510f2ca4"));
    }
}