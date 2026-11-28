package de.jlu.rba.rtt;

import java.util.Objects;

import org.jboss.logging.Logger;
import org.keycloak.Config;

public final class RttConfig {

    private static final Logger logger = Logger.getLogger(RttConfig.class);

    public static final String KEY_RTT_ENABLED = "rtt-enabled";
    public static final boolean DEFAULT_RTT_ENABLED = false;

    public static final String SOURCE_SPI = "authenticator";
    public static final String SOURCE_PROVIDER = "rba-authenticator";
    public static final String SOURCE_LABEL = SOURCE_SPI + "/" + SOURCE_PROVIDER;

    private RttConfig() {
    }

    public static boolean resolvePrimary(Config.Scope authenticatorScope) {
        Objects.requireNonNull(authenticatorScope, "authenticatorScope must not be null");
        return authenticatorScope.getBoolean(KEY_RTT_ENABLED, DEFAULT_RTT_ENABLED);
    }

    public static boolean resolveFromSource(Config.Scope ownScope, String ownScopeLabel) {
        return resolveFromSource(Config.scope(SOURCE_SPI, SOURCE_PROVIDER), ownScope, ownScopeLabel);
    }

    public static boolean resolveFromSource(Config.Scope sourceScope, Config.Scope ownScope, String ownScopeLabel) {
        Objects.requireNonNull(ownScope, "ownScope must not be null");
        Objects.requireNonNull(ownScopeLabel, "ownScopeLabel must not be null");

        if (ownScope.get(KEY_RTT_ENABLED) != null) {
            logger.warnf("RBA RTT: '%s' in scope '%s' is ignored. Authoritative flag is --spi-" + SOURCE_SPI + "-" + SOURCE_PROVIDER + "-" + KEY_RTT_ENABLED, KEY_RTT_ENABLED, ownScopeLabel);
        }
        return sourceScope.getBoolean(KEY_RTT_ENABLED, DEFAULT_RTT_ENABLED);
    }
}
