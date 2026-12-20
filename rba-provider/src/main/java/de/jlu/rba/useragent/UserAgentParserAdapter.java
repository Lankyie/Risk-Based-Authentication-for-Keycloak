package de.jlu.rba.useragent;

import org.jboss.logging.Logger;

import ua_parser.Client;
import ua_parser.Parser;

public class UserAgentParserAdapter {
    private final Parser parser;
    private static final Logger logger = Logger.getLogger(UserAgentParserAdapter.class);

    public UserAgentParserAdapter(Parser parser) {
        this.parser = parser;
    }

    public ParsedUserAgent parse(String sanitizedUa) {
        try {
            Client client = parser.parse(sanitizedUa);
            return new ParsedUserAgent(client);
        } catch (RuntimeException e) {
            logger.debug("RBA UserAgent parsing failed.");
            return ParsedUserAgent.empty();
        }
    }
}