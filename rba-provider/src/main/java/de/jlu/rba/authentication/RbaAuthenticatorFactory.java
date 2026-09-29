package de.jlu.rba.authentication;

import java.io.File;
import java.io.IOException;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.timer.TimerProvider;

import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.geoIp.GeoIpService;
import de.jlu.rba.model.ExtendRiskEngine;
import de.jlu.rba.model.FeatureWeightings;
import de.jlu.rba.model.FeatureWeightingsFactory;
import de.jlu.rba.model.FnnRiskEngine;
import de.jlu.rba.model.RiskEngine;
import de.jlu.rba.model.ScoringModel;
import de.jlu.rba.model.SimpleRiskEngine;
import de.jlu.rba.model.Thresholds;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.rtt.RttMeasurementProvider;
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
    private static final String GEOIP_RELOAD_TASK = "rba-geoip-reload";
    private static final String RISK_THRESHOLD_MFA = "risk-threshold-mfa";
    private static final String RISK_THRESHOLD_REJECT_LOGINS = "risk-threshold-reject-logins";
    private static final String RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED = "risk-threshold-reject-logins-activated";
    private static final String SCORING_ENGINE = "scoring-engine";
    private static final String RTT_ENABLED = "rtt-enabled";

    private static int maxHistoryRows;
    private static TofuMode tofuMode;
    private static int tofuThreshold;
    private static RttMeasurementProvider rttMeasurementProvider;
    private static double riskThresholdMfa;
    private static double riskThresholdRejectLogins;
    private static boolean riskThresholdRejectLoginsActivated;
    private static ScoringModel scoringModel;
    private static boolean rttEnabled;

    private static final int DEFAULT_MAX_HISTORY_ROWS = 10_000;
    private static final int DEFAULT_GEOIP_RELOAD_INTERVAL_MINUTES = 15;
    private static final int DEFAULT_TOFU_THRESHOLD = 12;
    private static final double DEFAULT_RISK_THRESHOLD_MFA = 0.5;
    private static final double DEFAULT_RISK_THRESHOLD_REJECT_LOGINS = 0.8;
    private static final boolean DEFAULT_RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED = true;
    private static final String DEFAULT_SCORING_ENGINE = "EXTEND";
    private static final boolean DEFAULT_RTT_ENABLED = false;

    private static final int RTT_MAX_PLAUSIBLE_MS = 2000;
    private static final int RTT_ROUNDS = 5;

    private static long geoIpReloadIntervalMs;

    @Override
    public Authenticator create(KeycloakSession session) {
        return new RbaAuthenticator(FEATURE_EXTRACTOR, userAgentComponent, geoIpComponent, rttMeasurementProvider, rttEnabled,
                scoringModel,
                maxHistoryRows, tofuMode,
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
        } catch (RuntimeException e) {
            logger.error("Failed to initialize UserAgentAnalyzer. User Agent Analysis will be disabled.", e);
            userAgentComponent = new UserAgentAnalyzerComponent(null, false);
        }

        rttEnabled = config.getBoolean(RTT_ENABLED, DEFAULT_RTT_ENABLED);

        if (rttEnabled) {
            rttMeasurementProvider = new RttMeasurementProvider(RTT_MAX_PLAUSIBLE_MS, RTT_ROUNDS);
            logger.infof("RttMeasurement initialized with %d ms at most per round.", RTT_MAX_PLAUSIBLE_MS);
        } else {
            rttMeasurementProvider = null;
            logger.info(("RTT measurement disabled."));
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
        } catch (IOException e) {
            logger.error("Failed to initialize GeoIpService. GeoIP lookup will be disabled.", e);
            geoIpComponent = new GeoIpComponent(null, countryFile, asnFile);
        }

        int maxRows = config.getInt(MAX_HISTORY_ROWS, DEFAULT_MAX_HISTORY_ROWS);
        if (maxRows <= 0) {
            throw new IllegalStateException("RBA: max-history-rows must be positive, got " + maxRows);
        }
        maxHistoryRows = maxRows;

        int threshold = config.getInt(TOFU_THRESHOLD, DEFAULT_TOFU_THRESHOLD);
        if (threshold <= 0) {
            throw new IllegalStateException("RBA: tofu-threshold must be positive, got " + threshold);
        }
        tofuThreshold = threshold;

        String mode = config.get(TOFU_MODE, TofuMode.OFF.name());
        tofuMode = TofuMode.OFF;
        if (mode != null) {
            try {
                tofuMode = TofuMode.valueOf(mode.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                logger.warnf("Unknown TOFU mode '%s', falling back to OFF.", mode);
            }
        }

        riskThresholdRejectLoginsActivated = config.getBoolean(RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED,
                DEFAULT_RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED);

        String riskThresholdMfaRaw = config.get(RISK_THRESHOLD_MFA, String.valueOf(DEFAULT_RISK_THRESHOLD_MFA));
        try {
            riskThresholdMfa = Double.parseDouble(riskThresholdMfaRaw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalStateException(
                    "RBA: risk-threshold-mfa must be a valid number between 0.10 and 0.99, got " + riskThresholdMfaRaw,
                    e);
        }

        if (riskThresholdMfa < 0.10 || riskThresholdMfa > 0.99) {
            throw new IllegalStateException(
                    "RBA: risk-threshold-mfa must be between 0.10 and 0.99, got " + riskThresholdMfa);
        }

        if (riskThresholdRejectLoginsActivated) {
            String riskThresholdRejectLoginsRaw = config.get(RISK_THRESHOLD_REJECT_LOGINS,
                    String.valueOf(DEFAULT_RISK_THRESHOLD_REJECT_LOGINS));
            try {
                riskThresholdRejectLogins = Double.parseDouble(riskThresholdRejectLoginsRaw.trim());
            } catch (NumberFormatException e) {
                throw new IllegalStateException(
                        "RBA: risk-threshold-reject-logins must be a valid number between 0.10 and 0.99, got "
                                + riskThresholdRejectLoginsRaw,
                        e);
            }

            if (riskThresholdRejectLogins < 0.10 || riskThresholdRejectLogins > 0.99) {
                throw new IllegalStateException("RBA: risk-threshold-reject-logins must be between 0.10 and 0.99, got "
                        + riskThresholdRejectLogins);
            }

            if (riskThresholdRejectLogins <= riskThresholdMfa) {
                throw new IllegalStateException(
                        "RBA: risk-threshold-reject-logins must be greater than risk-threshold-mfa, got "
                                + riskThresholdRejectLogins + " <= " + riskThresholdMfa);
            }
        }

        String scoringEngine = config.get(SCORING_ENGINE, DEFAULT_SCORING_ENGINE);
        FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(rttEnabled);

        if (scoringEngine == null || scoringEngine.isBlank()) {
            scoringEngine = DEFAULT_SCORING_ENGINE;
            logger.warn(
                    "scoring-engine could not be identified. Reverting to default engine: " + DEFAULT_SCORING_ENGINE);
        }

        String normalizesScoringEngine = scoringEngine.trim().toUpperCase(Locale.ROOT);
        if ("SIMPLE".equals(normalizesScoringEngine) && rttEnabled) {
            logger.warn("RBA: scoring-engine=SIMPLE does not score RTT_BUCKET. RTT measurement is enabled and will be measured and stored, but it is not included in the SIMPLE risk score.");
        }

        RiskEngine engine = switch (scoringEngine.trim().toUpperCase(Locale.ROOT)) {
            case "SIMPLE" -> new SimpleRiskEngine(weightings);
            case "EXTEND" -> new ExtendRiskEngine(weightings);
            case "FNN" -> new FnnRiskEngine(weightings);
            default -> throw new IllegalStateException("RBA: unknown scoring-engine '" + scoringEngine + "'");
        };

        Thresholds thresholds = new Thresholds(riskThresholdMfa, riskThresholdRejectLogins,
                riskThresholdRejectLoginsActivated);

        scoringModel = new ScoringModel(engine, thresholds, weightings);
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
        return true;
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