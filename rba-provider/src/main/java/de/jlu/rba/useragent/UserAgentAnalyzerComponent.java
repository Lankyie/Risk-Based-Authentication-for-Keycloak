package de.jlu.rba.useragent;

import de.jlu.rba.model.source.RiskSource;
import de.jlu.rba.model.source.RiskSourceComponent;

public class UserAgentAnalyzerComponent implements RiskSourceComponent {
    private final UserAgentAnalyzer analyzer;
    private final boolean isAvailable;

    public UserAgentAnalyzerComponent(UserAgentAnalyzer analyzer, boolean isAvailable) {
        this.analyzer = analyzer;
        this.isAvailable = isAvailable;
    }

    @Override
    public RiskSource source() {
        return RiskSource.USER_AGENT_PARSER;
    }

    @Override
    public boolean isAvailable() {
        return isAvailable;
    }

    public java.util.Optional<UserAgentAnalyzer> getAnalyzer() {
        return java.util.Optional.ofNullable(analyzer);
    }
}
