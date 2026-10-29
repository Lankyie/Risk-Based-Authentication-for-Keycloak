package de.jlu.rba.authentication;

import java.io.File;
import java.io.IOException;
import java.time.Duration;
import java.util.Arrays;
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
import de.jlu.rba.model.FnnModelLoader;
import de.jlu.rba.model.FnnRiskEngine;
import de.jlu.rba.model.RiskEngine;
import de.jlu.rba.model.ScoringModel;
import de.jlu.rba.model.SimpleRiskEngine;
import de.jlu.rba.model.Thresholds;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.model.TofuPolicy;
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
    private static final String RBA_MODEL = "rba-model";
    private static final String RTT_ENABLED = "rtt-enabled";

    private static int maxHistoryRows;
    private static RttMeasurementProvider rttMeasurementProvider;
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

    private static final String TOFU_PREFIX = "tofu-";
    private static final String GEOIP_RELOAD_INTERVAL_MINUTES = "geoip-reload-interval-minutes";
    private static final List<String> SUPPORTED_MODELS = List.of("SIMPLE", "EXTEND", "FNN");
    private static final int RTT_MAX_PLAUSIBLE_MS = 2000;
    private static final int RTT_ROUNDS = 5;

    private static long geoIpReloadIntervalMs;
    private static TofuPolicy tofuPolicy;

    @Override
    public Authenticator create(KeycloakSession session) {
        return new RbaAuthenticator(FEATURE_EXTRACTOR, userAgentComponent, geoIpComponent, rttMeasurementProvider,
                rttEnabled,
                scoringModel, tofuPolicy, maxHistoryRows);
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
            logger.info("RTT measurement disabled.");
        }

        int geoIpReloadIntervalMinutes = config.getInt(GEOIP_RELOAD_INTERVAL_MINUTES,
                DEFAULT_GEOIP_RELOAD_INTERVAL_MINUTES);
        if (geoIpReloadIntervalMinutes <= 0) {
            throw new IllegalStateException(
                    "RBA: " + GEOIP_RELOAD_INTERVAL_MINUTES + " must be positive, got " + geoIpReloadIntervalMinutes);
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

        int tofuThreshold = config.getInt(TOFU_THRESHOLD, DEFAULT_TOFU_THRESHOLD);
        if (tofuThreshold <= 0) {
            throw new IllegalStateException("RBA: " + TOFU_THRESHOLD + " must be positive, got " + tofuThreshold);
        }
        TofuMode tofuMode = parseTofuMode(config.get(TOFU_MODE, TofuMode.LOG_AND_ALLOW.name()));

        FeatureWeightings weightings;
        try {
            weightings = FeatureWeightingsFactory.defaultWeightings(rttEnabled);
        } catch (RuntimeException e) {
            throw new IllegalStateException("RBA: failed to initialize default feature weightings.", e);
        }

        RiskEngine engine = createEngine(config, RBA_MODEL, DEFAULT_SCORING_ENGINE, weightings);
        if (engine instanceof FnnRiskEngine) {
            logger.warn(
                    "RBA: model=FNN is not production-ready - weights are fitted to another population (thresholds uncalibrated after switching), floor ~500 users, published model is own attack surface. See operator notes before enabling.");
        }
        if (rttEnabled) {
            if (engine instanceof FnnRiskEngine) {
                logger.warn(
                        "RBA: rtt-enabled=true, but FNN does not use RTT for scoring. RTT measurements may be collected but do not affect the FNN risk score.");
            }
            if (engine instanceof SimpleRiskEngine) {
                logger.warn(
                        "RBA: rtt-enabled=true, but SIMPLE does not use RTT for scoring. RTT measurements may be collected but do not affect the SIMPLE risk score.");
            }
        }

        scoringModel = new ScoringModel(engine, readThresholds(config, ""));
        tofuPolicy = new TofuPolicy(tofuMode, tofuThreshold,
                new ScoringModel(new SimpleRiskEngine(weightings), readTofuThresholds(config)));

        logger.infof(
                "RBA initialized: model=%s, mfa-threshold=%.3f, reject-threshold=%.3f, reject-activated=%s, rtt-enabled=%s, tofu-mode=%s, tofu-threshold=%d, max-history-rows=%d, geoip-reload-interval-minutes=%d",
                engine.modelId(), scoringModel.thresholds().mfaThreshold(), scoringModel.thresholds().rejectThreshold(),
                scoringModel.thresholds().rejectThresholdEnabled(), rttEnabled, tofuMode, tofuThreshold, maxHistoryRows,
                geoIpReloadIntervalMinutes);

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

    private static TofuMode parseTofuMode(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalStateException("RBA: " + TOFU_MODE + " must not be blank.");
        }
        try {
            return TofuMode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("RBA: unknown " + TOFU_MODE + " '" + raw + "', expected one of "
                    + Arrays.toString(TofuMode.values()), e);
        }
    }

    private static RiskEngine createEngine(Scope config, String key, String defaultEngine,
            FeatureWeightings weightings) {

        String raw = config.get(key, defaultEngine);

        if (raw == null || raw.isBlank()) {
            throw new IllegalStateException("RBA: " + key + " must not be null or blank.");
        }

        String name = raw.trim().toUpperCase(Locale.ROOT);

        return switch (name) {
            case "SIMPLE" -> new SimpleRiskEngine(weightings);
            case "EXTEND" -> new ExtendRiskEngine(weightings);
            case "FNN" -> {
                try {
                    yield new FnnRiskEngine(FnnModelLoader.loadDefault());
                } catch (RuntimeException e) {
                    throw new IllegalStateException(
                            "RBA: failed to initialize FNN model for " + key + "=FNN: " + e.getMessage(), e);
                }
            }
            default -> throw new IllegalStateException(
                    "RBA: unknown " + key + " '" + raw + "', expected one of " + SUPPORTED_MODELS);
        };
    }

    private static Thresholds readThresholds(Scope config, String prefix) {
        boolean rejectActivated = config.getBoolean(prefix + RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED,
                DEFAULT_RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED);
        double mfa = readThreshold(config, prefix + RISK_THRESHOLD_MFA, DEFAULT_RISK_THRESHOLD_MFA);
        double reject = rejectActivated
                ? readThreshold(config, prefix + RISK_THRESHOLD_REJECT_LOGINS, DEFAULT_RISK_THRESHOLD_REJECT_LOGINS)
                : DEFAULT_RISK_THRESHOLD_REJECT_LOGINS;

        try {
            return new Thresholds(mfa, reject, rejectActivated);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("RBA: invalid " + prefix + "risk thresholds: " + e.getMessage(), e);
        }
    }

    static Thresholds readTofuThresholds(Scope config) {
        for (String ignored : List.of(TOFU_PREFIX + RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED,
                TOFU_PREFIX + RISK_THRESHOLD_REJECT_LOGINS)) {
            if (config.get(ignored) != null) {
                logger.warnf(
                        "RBA: '%s' is ignored. The TOFU model scores on {0, 0.5, 1} and never rejects: a regular user on a new device from a new network already reaches 1.0.",
                        ignored);
            }
        }

        double mfa = readThreshold(config, TOFU_PREFIX + RISK_THRESHOLD_MFA, DEFAULT_RISK_THRESHOLD_MFA);
        try {
            return Thresholds.mfaOnly(mfa);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("RBA: invalid " + TOFU_PREFIX + "risk thresholds: " + e.getMessage(), e);
        }
    }

    private static double readThreshold(Scope config, String key, double defaultValue) {
        String raw = config.get(key, String.valueOf(defaultValue));

        double value;
        try {
            value = Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalStateException("RBA: " + key + " must be a valid number between " + Thresholds.MIN
                    + " and " + Thresholds.MAX + ", got " + raw, e);
        }
        try {
            return Thresholds.requireInRange("RBA: " + key, value);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(e.getMessage(), e);
        }
    }
}