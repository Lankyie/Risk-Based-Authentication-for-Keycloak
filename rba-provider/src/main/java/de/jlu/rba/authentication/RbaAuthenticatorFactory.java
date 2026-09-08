package de.jlu.rba.authentication;

import java.io.File;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.timer.TimerProvider;

import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.geoIp.GeoIpService;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.userAgent.DeviceTypeResolver;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;
import de.jlu.rba.userAgent.UserAgentParserAdapter;
import de.jlu.rba.userAgent.UserAgentSanitizer;
import ua_parser.Parser;

public class RbaAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "rba-authenticator";
    private static final Logger logger = Logger.getLogger(RbaAuthenticatorFactory.class);

    static final Requirement[] requirementChoices = { Requirement.REQUIRED, Requirement.DISABLED };
    private static final RbaFeatureExtractor FEATURE_EXTRACTOR = new RbaFeatureExtractor();
    private static UserAgentAnalyzerComponent userAgentComponent;
    private static GeoIpComponent geoIpComponent;

    private static final String MAX_HISTORY_ROWS = "max-history-rows";
    private static final String TOFU_MODE = "tofu-mode";
    private static final String TOFU_THRESHOLD = "tofu-threshold";
    private static int maxHistoryRows;
    private static TofuMode tofuMode;
    private static int tofuThreshold;

    private static final String GEOIP_RELOAD_TASK = "rba-geoip-reload";
    private static final int DEFAULT_GEOIP_RELOAD_INTERVAL_MINUTES = 15;

    private static long geoIpReloadIntervalMs;

    @Override
    public Authenticator create(KeycloakSession session) {
        return new RbaAuthenticator(FEATURE_EXTRACTOR, userAgentComponent, geoIpComponent, maxHistoryRows, tofuMode,
                tofuThreshold);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        try {
            UserAgentAnalyzer analyzer = new UserAgentAnalyzer(new UserAgentSanitizer(),
                    new UserAgentParserAdapter(new Parser()), new DeviceTypeResolver());
            userAgentComponent = new UserAgentAnalyzerComponent(analyzer, true);
            logger.info("UserAgentAnalyzer successfully initialized.");
        } catch (Throwable t) {
            logger.error("Failed to initialize UserAgentAnalyzer.", t);
            userAgentComponent = new UserAgentAnalyzerComponent(null, false);
        }

        int geoIpReloadIntervalMinutes = config.getInt("geoip-interval-minutes", DEFAULT_GEOIP_RELOAD_INTERVAL_MINUTES);
        if (geoIpReloadIntervalMinutes <= 0) {
            throw new IllegalStateException(
                    "RBA: geoip-interval-minutes must be positive, got " + geoIpReloadIntervalMinutes);
        }
        geoIpReloadIntervalMs = Duration.ofMinutes(geoIpReloadIntervalMinutes).toMillis();

        File countryFile = null;
        File asnFile = null;
        try {
            countryFile = new File(
                    config.get("country-db-path", "/opt/keycloak/data/geoip/GeoLite2-Country.mmdb"));
            asnFile = new File(config.get("asn-db-path", "/opt/keycloak/data/geoip/GeoLite2-ASN.mmdb"));

            geoIpComponent = new GeoIpComponent(GeoIpService.open(countryFile, asnFile), countryFile, asnFile);
            logger.info("GeoIpService successfully initialized.");

        } catch (Throwable t) {
            logger.error("Failed to initialize GeoIpService.", t);
            geoIpComponent = new GeoIpComponent(null, countryFile, asnFile);
        }

        Integer maxRows = config.getInt(MAX_HISTORY_ROWS, 500000);
        maxHistoryRows = maxRows == null ? 500000 : maxRows;

        Integer threshold = config.getInt(TOFU_THRESHOLD, 12);
        tofuThreshold = threshold == null ? 12 : threshold;

        String mode = config.get(TOFU_MODE, TofuMode.OFF.name());
        tofuMode = TofuMode.OFF;
        if (mode != null) {
            try {
                tofuMode = TofuMode.valueOf(mode.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                logger.errorf("Unknown TOFU mode '%s', falling back to OFF.", mode);
            }
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        KeycloakModelUtils.runJobInTransaction(factory, session -> {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            timer.scheduleTask(taskSession -> geoIpComponent.reloadIfChanged(), geoIpReloadIntervalMs,
                    GEOIP_RELOAD_TASK);
        });
        // Without a startup run, a load that failed at server start would persist until
        // the first timer tick, even though the authenticator fails closed on every
        // login while GeoIp is unavailable. Deliberately run on every node:
        // reloadIfChanged loads into process memory, so the state is node-local.
        geoIpComponent.reloadIfChanged();
    }

    @Override
    public String getDisplayType() {
        return "Risk-based Authentication";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return requirementChoices;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }

    @Override
    public String getHelpText() {
        return "Calculates a risk score based on user and network parameters and dynamically requires MFA or blocks the login attempt depending on the risk score and thresholds";
    }

    @Override
    public void close() {
        if (geoIpComponent != null) {
            geoIpComponent.close();
        }
    }
}