package de.jlu.rba.model.engine;

import java.util.Objects;

record LikelihoodConfiguration(boolean smoothLocalMarginal, boolean smoothGlobalMarginal, UnseenModel unseenModel) {

    LikelihoodConfiguration {
        Objects.requireNonNull(unseenModel, "Unseen model must not be null.");
    }

    static LikelihoodConfiguration extend() {
        // Local marginal smoothing is disabled in alignment with the reference
        // implementation by Wiefling et al. (2021). Global marginal smoothing is
        // enabled beause k = 0 at the global level. STAR accounts for unseen values
        // beyond observed values.
        return new LikelihoodConfiguration(false, true, UnseenModel.STAR);
    }

    static LikelihoodConfiguration fnn() {
        return new LikelihoodConfiguration(true, true, UnseenModel.CHAIN);
    }
}