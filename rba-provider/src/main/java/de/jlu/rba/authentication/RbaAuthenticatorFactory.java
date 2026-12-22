package de.jlu.rba.authentication;

import java.io.File;
import java.io.IOException;
import java.time.Duration;
import java.util.EnumMap;
import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.timer.TimerProvider;

import de.jlu.rba.RbaVersion;
import de.jlu.rba.geoip.GeoIpComponent;
import de.jlu.rba.geoip.GeoIpService;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.engine.ExtendRiskEngine;
import de.jlu.rba.model.engine.FeatureWeightings;
import de.jlu.rba.model.engine.FeatureWeightingsFactory;
import de.jlu.rba.model.engine.FnnModelLoader;
import de.jlu.rba.model.engine.FnnRiskEngine;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.SimpleRiskEngine;
import de.jlu.rba.persistence.KeycloakTransactionRunner;
import de.jlu.rba.persistence.TransactionRunner;
import de.jlu.rba.rtt.RttConfig;
import de.jlu.rba.rtt.RttConstants;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.useragent.DeviceTypeResolver;
import de.jlu.rba.useragent.UserAgentAnalyzer;
import de.jlu.rba.useragent.UserAgentAnalyzerComponent;
import de.jlu.rba.useragent.UserAgentParserAdapter;
import de.jlu.rba.useragent.UserAgentSanitizer;
import ua_parser.Parser;

public class RbaAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "rba-authenticator";
    private static final Logger logger = Logger.getLogger(RbaAuthenticatorFactory.class);

    static final Requirement[] requirementChoices = { Requirement.REQUIRED, Requirement.DISABLED };
    private static final RbaFeatureExtractor FEATURE_EXTRACTOR = new RbaFeatureExtractor();
    private UserAgentAnalyzerComponent userAgentComponent;
    private GeoIpComponent geoIpComponent;

    private static final String MAX_HISTORY_ROWS = "max-history-rows";
    private static final String GEOIP_RELOAD_TASK = "rba-geoip-reload";
    private static final String GEOIP_RELOAD_INTERVAL_MINUTES = "geoip-reload-interval-minutes";
    private static final String TOFU_PREFIX = "tofu-";

    private int maxHistoryRows;
    private RttMeasurementProvider rttMeasurementProvider;
    private StepSettingsResolver settingsResolver;
    private boolean rttEnabled;
    private long geoIpReloadIntervalMs;
    private volatile KeycloakSessionFactory sessionFactory;
    private TransactionRunner transactionRunner;
    private volatile List<ProviderConfigProperty> configProperties = List.of();

    private static final int DEFAULT_MAX_HISTORY_ROWS = 10_000;
    private static final int DEFAULT_GEOIP_RELOAD_INTERVAL_MINUTES = 15;

    @Override
    public Authenticator create(KeycloakSession session) {
        return new RbaAuthenticator(transactionRunner, FEATURE_EXTRACTOR, userAgentComponent, geoIpComponent,
                rttMeasurementProvider,
                rttEnabled,
                settingsResolver, maxHistoryRows);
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
            userAgentComponent = new UserAgentAnalyzerComponent(analyzer);
            logger.info("RBA UserAgentAnalyzer successfully initialized.");
        } catch (RuntimeException e) {
            throw new IllegalStateException("RBA: failed to initialize UserAgentAnalyzer.", e);
        }

        this.rttEnabled = RttConfig.resolvePrimary(config);

        if (rttEnabled) {
            rttMeasurementProvider = new RttMeasurementProvider(RttConstants.RTT_MAX_PLAUSIBLE_MS,
                    RttConstants.RTT_MIN_ROUNDS);
            logger.infof("RBA RttMeasurement initialized with %d ms at most per round.",
                    RttConstants.RTT_MAX_PLAUSIBLE_MS);
        } else {
            rttMeasurementProvider = null;
            logger.info("RBA RTT measurement disabled.");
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
            logger.info("RBA GeoIpService successfully initialized.");
        } catch (IOException e) {
            logger.error("RBA GeoIP failed to initialize GeoIpService. GeoIP lookup will be disabled.", e);
            geoIpComponent = new GeoIpComponent(null, countryFile, asnFile);
        }

        int maxRows = config.getInt(MAX_HISTORY_ROWS, DEFAULT_MAX_HISTORY_ROWS);
        if (maxRows <= 0) {
            throw new IllegalStateException("RBA: max-history-rows must be positive, got " + maxRows);
        }
        maxHistoryRows = maxRows;

        warnIgnoredTofuRejectKeys(config);

        RiskStepSettings serverDefaults;
        try {
            serverDefaults = RiskStepSettings.parse(config::get, RiskStepSettings.BUILT_IN_DEFAULTS);
        } catch (InvalidRiskStepSettingsException e) {
            throw new IllegalStateException("RBA Config invalid configuration: " + e.getMessage(), e);
        }
        this.configProperties = buildConfigProperties(serverDefaults);

        FeatureWeightings weightings;
        try {
            weightings = FeatureWeightingsFactory.defaultWeightings(rttEnabled);
        } catch (RuntimeException e) {
            throw new IllegalStateException("RBA: failed to initialize default feature weightings.", e);
        }

        EnumMap<EngineKind, RiskEngine> engines = buildEngines(weightings);
        RiskEngine engine = engines.get(serverDefaults.engine());
        if (engine instanceof FnnRiskEngine) {
            logger.warn(
                    "RBA FNN model=FNN is not production-ready - weights are fitted to another population (thresholds uncalibrated after switching), floor ~500 users, published model is own attack surface. See README warning 'Limits of the bundled FNN model' before enabling.");
        }
        if (rttEnabled) {
            if (engine instanceof FnnRiskEngine) {
                logger.warn(
                        "RBA RTT rtt-enabled=true, but FNN does not use RTT for scoring. RTT measurements may be collected but do not affect the FNN risk score.");
            }
            if (engine instanceof SimpleRiskEngine) {
                logger.warn(
                        "RBA RTT rtt-enabled=true, but SIMPLE does not use RTT for scoring. RTT measurements may be collected but do not affect the SIMPLE risk score.");
            }
        }

        this.settingsResolver = new StepSettingsResolver(serverDefaults, engines);

        logger.infof(
                "RBA initialized: version=%s, model=%s, mfa-threshold=%.3f, reject-threshold=%.3f, reject-activated=%s, rtt-enabled=%s, tofu-mode=%s, tofu-threshold=%d,"
                        + " tofu-risk-threshold-mfa=%.3f, max-history-rows=%d, geoip-reload-interval-minutes=%d, geoip-country-db=%s, geoip-asn-db=%s",
                RbaVersion.current(), engine.modelId(), serverDefaults.thresholds().mfaThreshold(),
                serverDefaults.thresholds().rejectThreshold(),
                serverDefaults.thresholds().rejectThresholdEnabled(), rttEnabled, serverDefaults.tofuMode(),
                serverDefaults.tofuThreshold(),
                serverDefaults.tofuThresholds().mfaThreshold(), maxHistoryRows,
                geoIpReloadIntervalMinutes, countryFile.getPath(), asnFile.getPath());
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        this.sessionFactory = factory;
        this.transactionRunner = new KeycloakTransactionRunner(factory);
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
        return requirementChoices.clone();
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
        return configProperties;
    }

    @Override
    public String getHelpText() {
        return "Calculates a risk score based on user and network parameters and dynamically requires MFA or blocks the login attempt depending on the risk score and thresholds";
    }

    @Override
    public void close() {
        KeycloakSessionFactory factory = this.sessionFactory;
        this.sessionFactory = null;

        if (factory != null) {
            KeycloakModelUtils.runJobInTransaction(factory, session -> {
                TimerProvider timer = session.getProvider(TimerProvider.class);
                if (timer != null) {
                    timer.cancelTask(GEOIP_RELOAD_TASK);
                }
            });
        }

        if (geoIpComponent != null) {
            geoIpComponent.close();
        }
    }

    private static void warnIgnoredTofuRejectKeys(Scope config) {
        for (String ignored : List.of(TOFU_PREFIX + RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED,
                TOFU_PREFIX + RiskStepSettings.KEY_THRESHOLD_REJECT)) {
            if (config.get(ignored) != null) {
                logger.warnf("RBA TOFU '%s' is ignored. The TOFU model scores on {0, 0.5, 1} and never rejects: "
                        + "a regular user on a new device from a new network already reaches 1.0.", ignored);
            }
        }
    }

    private static RiskEngine createEngine(EngineKind kind, FeatureWeightings weightings) {
        return switch (kind) {
            case SIMPLE -> new SimpleRiskEngine(weightings);
            case EXTEND -> new ExtendRiskEngine(weightings);
            case FNN -> {
                try {
                    yield new FnnRiskEngine(FnnModelLoader.loadDefault());
                } catch (RuntimeException e) {
                    throw new IllegalStateException(
                            "RBA: failed to initialize FNN model for " + RiskStepSettings.KEY_MODEL + "=FNN: "
                                    + e.getMessage(),
                            e);
                }
            }
        };
    }

    private static EnumMap<EngineKind, RiskEngine> buildEngines(FeatureWeightings weightings) {
        EnumMap<EngineKind, RiskEngine> map = new EnumMap<>(EngineKind.class);
        for (EngineKind kind : EngineKind.values()) {
            map.put(kind, createEngine(kind, weightings));
        }
        return map;
    }

    private static List<ProviderConfigProperty> buildConfigProperties(RiskStepSettings defaults) {
        List<String> engines = List.of(EngineKind.values()).stream().map(Enum::name).toList();
        List<String> tofuModes = List.of(TofuMode.values()).stream().map(Enum::name).toList();

        ProviderConfigurationBuilder builder = ProviderConfigurationBuilder.create();

        builder.property().name(RiskStepSettings.KEY_MODEL).label("Risk model")
                .helpText("Engine that scores users after the TOFU phase. The engines share the score range but not "
                        + "the score distribution, so retune the thresholds after switching. SIMPLE and FNN ignore RTT "
                        + "measurements. Read the README section Limits of the bundled FNN model before choosing FNN.")
                .type(ProviderConfigProperty.LIST_TYPE).options(engines).defaultValue(defaults.engine().name()).add();

        builder.property().name(RiskStepSettings.KEY_THRESHOLD_MFA).label("MFA risk threshold")
                .helpText("Logins with a risk score at or above this value must pass the second factor. Decimal "
                        + "number with a dot, from 0.10 to 0.99. An invalid value makes every login through this step require the "
                        + "second factor, and users without one are denied.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue(String.valueOf(defaults.thresholds().mfaThreshold())).add();

        builder.property().name(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED).label("Reject high-risk logins")
                .helpText("Deny logins with a risk score at or above the reject risk threshold. The user sees the "
                        + "same message as after a wrong password, and the attempt does not count towards brute force protection. "
                        + "Users in the TOFU phase are never denied by their score.")
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .defaultValue(String.valueOf(defaults.thresholds().rejectThresholdEnabled())).add();

        builder.property().name(RiskStepSettings.KEY_THRESHOLD_REJECT).label("Reject risk threshold")
                .helpText("Logins with a risk score at or above this value are denied. Only read when Reject "
                        + "high-risk logins is on. Decimal number with a dot, from 0.10 to 0.99, greater than the MFA risk threshold. "
                        + "An invalid value makes every login through this step require the second factor, and users without one are denied.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue(String.valueOf(defaults.thresholds().rejectThreshold())).add();

        builder.property().name(RiskStepSettings.KEY_TOFU_MODE).label("TOFU mode").helpText(
                "Decides logins of new users. A user is new while they have fewer recorded logins than the TOFU history "
                        + "threshold. A user without any recorded login always has to pass the second factor and sets one up if needed, "
                        + "whatever the mode. REQUIRE_MFA asks for the second factor on every login of a new user. LOG_AND_ALLOW lets these "
                        + "logins through without a check and records them as the user's baseline, so a stolen password works without a second "
                        + "factor until the threshold is reached. SIMPLE scores them with the SIMPLE engine against the TOFU MFA risk threshold "
                        + "and never denies. The realm must have the required action CONFIGURE_TOTP enabled, otherwise users without a second "
                        + "factor cannot log in.")
                .type(ProviderConfigProperty.LIST_TYPE).options(tofuModes).defaultValue(defaults.tofuMode().name())
                .add();

        builder.property().name(RiskStepSettings.KEY_TOFU_THRESHOLD).label("TOFU history threshold")
                .helpText(
                        "Number of recorded logins from which the risk model scores a user. Users with fewer are handled by "
                                + "the TOFU mode. Only successful logins within the statistics window count, as of the last statistics rebuild. "
                                + "Whole number of at least 1. With 1, only the login without any history is in the TOFU phase and the TOFU mode has "
                                + "no effect. An invalid value makes every login through this step require the second factor, and users without one are denied.")
                .type(ProviderConfigProperty.INTEGER_TYPE).defaultValue(String.valueOf(defaults.tofuThreshold())).add();

        builder.property().name(RiskStepSettings.KEY_TOFU_THRESHOLD_MFA).label("TOFU MFA risk threshold")
                .helpText(
                        "Only used with TOFU mode SIMPLE. New users whose SIMPLE score is at or above this value must pass the second factor. "
                                + "A new device in a new network already scores 1.0. Decimal number with a dot, from 0.10 to 0.99. Even with another TOFU "
                                + "mode, an invalid value makes every login through this step require the second factor, and users without one are denied.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue(String.valueOf(defaults.tofuThresholds().mfaThreshold())).add();

        return List.copyOf(builder.build());
    }
}