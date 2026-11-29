package de.jlu.rba.model.engine;

import java.util.Objects;

import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

public final class FnnRiskEngine implements RiskEngine {

    private final FnnModel model;

    public FnnRiskEngine(FnnModel model) {
        this.model = Objects.requireNonNull(model, "FNN model must not be null.");
    }

    @Override
    public RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats) {
        Objects.requireNonNull(loginContext, "Login context must not be null.");
        Objects.requireNonNull(userHistory, "User history must not be null.");
        Objects.requireNonNull(globalStats, "Global stats must not be null.");

        long userRows = userHistory.loadedRows();
        long numGlobal = globalStats.numGlobal();
        long numUsers = globalStats.numUsers();

        if (numGlobal < 0 || numUsers < 0) {
            throw new IllegalStateException(
                    "Global stats must not be negative: numGlobal=" + numGlobal + ", numUsers=" + numUsers);
        }

        if (numGlobal == 0 || numUsers == 0) {
            throw new IllegalStateException(
                    "Global stats must not be empty, scoring with FnnRiskEngine not possible: numGlobal=" + numGlobal
                            + ", numUsers=" + numUsers);
        }

        if (userRows < 0) {
            throw new IllegalStateException("User history must not be negative.");
        }

        if (userRows > numGlobal) {
            throw new IllegalStateException("User history (" + userRows + ") exceeds global history (" + numGlobal
                    + "): statistics window is inconsistent.");
        }

        if (userRows == 0) {
            throw new IllegalStateException("User history must contain at least one row.");
        }

        LikelihoodEstimator estimator = new LikelihoodEstimator(userHistory, globalStats,
                LikelihoodConfiguration.fnn());
        FeatureValues values = loginContext.features();

        double[] inputs = FnnInputs.assemble(
                feature -> estimator.marginalLikelihood(feature, values.getValue(feature), LikelihoodSide.LOCAL),
                feature -> estimator.marginalLikelihood(feature, values.getValue(feature), LikelihoodSide.GLOBAL),
                (double) userRows / numGlobal, 1.0 / numUsers);

        return new RiskScore(model.score(inputs));
    }

    @Override
    public String modelId() {
        return "FNN " + model.name() + "@" + model.sourceSha256();
    }
}
