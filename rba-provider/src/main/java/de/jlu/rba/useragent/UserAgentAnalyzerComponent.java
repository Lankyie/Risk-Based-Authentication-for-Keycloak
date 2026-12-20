package de.jlu.rba.useragent;

import java.util.Objects;

import de.jlu.rba.model.source.RiskSource;
import de.jlu.rba.model.source.RiskSourceComponent;

public class UserAgentAnalyzerComponent implements RiskSourceComponent {
    private final UserAgentAnalyzer analyzer;

    public UserAgentAnalyzerComponent(UserAgentAnalyzer analyzer) {
        this.analyzer = Objects.requireNonNull(analyzer, "analyzer must not be null");
    }

    @Override
    public RiskSource source() {
        return RiskSource.USER_AGENT_PARSER;
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    public UserAgentAnalyzer getAnalyzer() {
        return analyzer;
    }
}
