package de.jlu.rba.authentication;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.validation.Validation;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.authentication.StepSettingsResolver.ResolvedStep;
import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoip.GeoIpComponent;
import de.jlu.rba.model.decision.RbaOutcome;
import de.jlu.rba.model.decision.RiskDecision;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.engine.FnnRiskEngine;
import de.jlu.rba.model.engine.RiskScore;
import de.jlu.rba.model.engine.ScoringModel;
import de.jlu.rba.model.engine.SimpleRiskEngine;
import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.feature.RttMeasurement;
import de.jlu.rba.model.feature.UserAgentFeatures;
import de.jlu.rba.model.source.ScoringGate;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.GlobalStatsSnapshot;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.UserHistory;
import de.jlu.rba.persistence.GlobalStatsSnapshotLoader;
import de.jlu.rba.persistence.LoginContextCodec;
import de.jlu.rba.persistence.LoginHistoryReader;
import de.jlu.rba.persistence.TransactionRunner;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.useragent.UserAgentAnalyzer;
import de.jlu.rba.useragent.UserAgentAnalyzerComponent;
import jakarta.persistence.EntityManager;

public class RbaAuthenticator implements Authenticator {

   private static final Logger logger = Logger.getLogger(RbaAuthenticator.class);

   private static final String HISTORY_WRITER_LISTENER = "rba-history-writer";
   private static final Set<String> WARNED_REALMS = ConcurrentHashMap.newKeySet();
   private static final Set<String> EVENTS_DISABLED_WARNED_REALMS = ConcurrentHashMap.newKeySet();
   private static final Duration ERROR_LOG_INTERVAL = Duration.ofMinutes(5);
   private static final ErrorThrottle STATS_THROTTLE = new ErrorThrottle("stats", "realm", ERROR_LOG_INTERVAL);
   private static final ErrorThrottle GEOIP_THROTTLE = new ErrorThrottle("GeoIP", null, ERROR_LOG_INTERVAL);
   private static final ErrorThrottle CONFIG_THROTTLE = new ErrorThrottle("Config", "config", ERROR_LOG_INTERVAL);
   private static final StepObservationTracker STEP_TRACKER = new StepObservationTracker();
   private static final String GEOIP_THROTTLE_KEY = "global";
   public static final String DECISION_NOTE = "rba.decision";
   static final String OUTCOME_DETAIL = "rba-outcome";
   static final String DECISION_DETAIL = "rba-decision";
   static final String TOFU_MODE_DETAIL = "rba-tofu-mode";
   static final String MODEL_DETAIL = "rba-model";
   static final String SCORE_DETAIL = "rba-score";
   static final String USER_ROWS_DETAIL = "rba-user-rows";

   private final TransactionRunner transactionRunner;
   private final RbaFeatureExtractor featureExtractor;
   private final UserAgentAnalyzerComponent userAgentComponent;
   private final GeoIpComponent geoIpComponent;
   private final RttMeasurementProvider rttMeasurementProvider;
   private final boolean rttEnabled;
   private final StepSettingsResolver settingsResolver;
   private final int maxHistoryRows;

   public RbaAuthenticator(TransactionRunner transactionRunner, RbaFeatureExtractor featureExtractor,
         UserAgentAnalyzerComponent userAgentComponent,
         GeoIpComponent geoIpComponent, RttMeasurementProvider rttMeasurementProvider, boolean rttEnabled,
         StepSettingsResolver settingsResolver, int maxHistoryRows) {
      this.transactionRunner = Objects.requireNonNull(transactionRunner, "transactionRunner must not be null.");
      this.featureExtractor = featureExtractor;
      this.userAgentComponent = userAgentComponent;
      this.geoIpComponent = geoIpComponent;
      this.rttMeasurementProvider = rttMeasurementProvider;
      this.rttEnabled = rttEnabled;
      this.settingsResolver = Objects.requireNonNull(settingsResolver, "settingsResolver must not be null.");
      if (maxHistoryRows <= 0) {
         throw new IllegalArgumentException("max-history-rows must be positive, got " + maxHistoryRows);
      }
      this.maxHistoryRows = maxHistoryRows;
   }

   @Override
   public void authenticate(AuthenticationFlowContext context) {

      KeycloakSession session = context.getSession();
      RealmModel realm = context.getRealm();
      UserModel user = context.getUser();
      String realmId = realm.getId();
      String userId = user.getId();
      Instant now = Instant.now();

      AuthenticatorConfigModel configuration = context.getAuthenticatorConfig();
      Map<String, String> stepConfig = (configuration == null || configuration.getConfig() == null) ? Map.of()
            : configuration.getConfig();
      String alias = resolveAlias(configuration);
      String executionId = context.getExecution().getId();

      ResolvedStep step;
      try {
         step = settingsResolver.resolve(stepConfig);
         if (configuration != null && configuration.getId() != null) {
            logRecoveryIfAny(configuration.getId(), CONFIG_THROTTLE);
         }
      } catch (InvalidRiskStepSettingsException e) {
         String configId = configuration.getId();
         String reason = "realm=" + realmId + ", alias=" + alias + ", " + e.getMessage() + ". Escalating as "
               + RbaOutcome.CONFIG_INVALID.name();
         reportThrottleAttempt(configId, now, reason, null, CONFIG_THROTTLE);
         handleEscalation(context, user, realmId, userId, reason, RbaOutcome.CONFIG_INVALID,
               RbaErrorCodes.RBA_CONFIG_INVALID);
         return;
      }

      logEffectiveStepIfChanged(realmId, alias, executionId, step);

      warnIfHistoryWriterMissing(realm);
      warnIfEventStorageDisabled(realm);

      String rawIp = context.getConnection().getRemoteAddr();
      String rawUserAgent = featureExtractor.extractUserAgent(session);

      ScoringGate gate = new ScoringGate();
      String normalizedIp = featureExtractor.normalizeIpAddress(rawIp);
      UserAgentFeatures userAgentFeatures = resolveUserAgent(rawUserAgent, gate);

      String countryCode = FeatureValues.UNRESOLVED;
      String asn = FeatureValues.UNRESOLVED;
      if (!geoIpComponent.isAvailable()) {
         String reason = "GeoIpComponent unavailable since startup";
         reportThrottleAttempt(GEOIP_THROTTLE_KEY, now, reason, null, GEOIP_THROTTLE);
         gate.record(geoIpComponent.source(), reason);
      } else if (!FeatureValues.UNRESOLVED.equals(normalizedIp)) {
         try {
            InetAddress inetAddress = InetAddress.getByName(normalizedIp);
            countryCode = geoIpComponent.getCountryCode(inetAddress);
            asn = geoIpComponent.getAsn(inetAddress);
            logRecoveryIfAny(GEOIP_THROTTLE_KEY, GEOIP_THROTTLE);
         } catch (UnknownHostException e) {
            logger.debugf("RBA IP could not parse normalized IP to InetAddress: %s", normalizedIp);
         } catch (IOException | GeoIp2Exception e) {
            String reason = "GeoIP database lookup execution failed";
            reportThrottleAttempt(GEOIP_THROTTLE_KEY, now, reason, e, GEOIP_THROTTLE);
            gate.record(geoIpComponent.source(), reason);
         }
      }

      RttMeasurement rttMeasurement = null;
      if (rttEnabled) {
         rttMeasurement = rttMeasurementProvider.measure(context, normalizedIp, gate);
         if (!rttMeasurement.reason().isMeasured()) {
            logger.debugf("RBA RTT: measurement unresolved for realm=%s user=%s: reason=%s", realmId, userId,
                  rttMeasurement.reason());
         }
      }

      if (!gate.canScore()) {
         handleEscalation(context, user, realmId, userId, gate.getFailures().toString(), RbaOutcome.SOURCE_UNAVAILABLE,
               RbaErrorCodes.RBA_SOURCE_UNAVAILABLE);
         return;
      }

      LoginContext loginContext = assemble(normalizedIp, rawUserAgent, userAgentFeatures.browser(),
            userAgentFeatures.os(), userAgentFeatures.deviceType(), countryCode, asn, realmId, userId, now,
            rttMeasurement);

      ReadSet readSet = ReadSet.forLogin(loginContext.features());

      long start = System.nanoTime();

      GlobalStatsSnapshot snapshot = null;
      UserHistory history = null;
      RiskDecision decision;
      RbaOutcome outcome;
      double scoreValue = Double.NaN;
      String modelId = null;
      Optional<TofuMode> tofu = Optional.empty();

      try {
         LoadedStats loaded = loadStatsSnapshotInTransaction(realmId, userId, readSet);
         snapshot = loaded.snapshot();
         history = loaded.history();
         logRecoveryIfAny(realmId, STATS_THROTTLE);
      } catch (IllegalStateException e) {
         logger.errorf(e, "RBA Stats failed to load global stats snapshot or user history for realm=%s", realmId);
         decision = RiskDecision.MFA;
         outcome = RbaOutcome.SCORING_FAILED;
      } catch (RuntimeException e) {
         reportThrottleAttempt(realmId, now, "failed to load stats or history. Escalating as SOURCE_UNAVAILABLE", e,
               STATS_THROTTLE);
         handleEscalation(context, user, realmId, userId, e.getClass().getSimpleName(), RbaOutcome.SOURCE_UNAVAILABLE,
               RbaErrorCodes.RBA_SOURCE_UNAVAILABLE);
         return;
      }

      if (history == null) {
         decision = RiskDecision.MFA;
         outcome = RbaOutcome.SCORING_FAILED;
      } else {
         if (history.isTruncated()) {
            logger.debugf("RBA History truncated for realm=%s, user=%s: scored on %d logins.", realmId, userId,
                  history.loadedRows());
         }
         logger.debugf("RBA History load: userRows=%d in %d ms.", history.loadedRows(),
               (System.nanoTime() - start) / 1_000_000);

         tofu = step.tofuPolicy().modeFor(history);
         tofu.ifPresent(tofuMode -> context.getEvent().detail(TOFU_MODE_DETAIL, tofuMode.name()));

         if (tofu.isPresent() && tofu.get() != TofuMode.SIMPLE) {
            decision = tofu.get() == TofuMode.REQUIRE_MFA ? RiskDecision.MFA : RiskDecision.ALLOW;
            outcome = RbaOutcome.TOFU;
         } else {
            ScoringModel model = tofu.isPresent() ? step.tofuPolicy().scoringModel() : step.scoringModel();
            modelId = model.engine().modelId();
            GlobalStats globalStats = snapshot;
            try {
               RiskScore riskScore = model.engine().score(loginContext, history, globalStats);
               scoreValue = riskScore.value();
               decision = model.thresholds().decide(riskScore);
               outcome = tofu.isPresent() ? RbaOutcome.TOFU : RbaOutcome.SCORED;
            } catch (IllegalStateException e) {
               logger.errorf(e, "RBA scoring failed for realm=%s. Failing semi-closed by requiring MFA.", realmId);
               scoreValue = Double.NaN;
               decision = RiskDecision.MFA;
               outcome = RbaOutcome.SCORING_FAILED;
            }
         }
      }

      String tofuLabel = tofu.map(TofuMode::name).orElse("NONE");
      String userRowsLabel = history != null ? Long.toString(history.loadedRows()) : "n/a";

      recordOutcome(context, outcome);
      context.getEvent().detail(DECISION_DETAIL, decision.name());
      if (modelId != null) {
         context.getEvent().detail(MODEL_DETAIL, modelId);
      }
      if (!Double.isNaN(scoreValue)) {
         context.getEvent().detail(SCORE_DETAIL, String.format(Locale.ROOT, "%.6f", scoreValue));
      }
      if (history != null) {
         context.getEvent().detail(USER_ROWS_DETAIL, Long.toString(history.loadedRows()));
      }
      context.getAuthenticationSession().setAuthNote(DECISION_NOTE, decision.name());

      if (decision == RiskDecision.ALLOW) {
         logger.debugf("RBA decision: realm=%s user=%s mode=%s outcome=%s decision=%s score=%.6f user_rows=%s", realmId,
               userId, tofuLabel, outcome, decision, scoreValue, userRowsLabel);
      } else {
         logger.infof("RBA decision: realm=%s user=%s mode=%s outcome=%s decision=%s score=%.6f user_rows=%s", realmId,
               userId, tofuLabel, outcome, decision, scoreValue, userRowsLabel);
      }
      logger.debugf("RBA context: realm=%s, user=%s, ctx=%s", realmId, userId, loginContext);

      switch (decision) {
         case REJECT -> {
            logger.warnf("RBA rejected login for realm=%s user=%s: outcome=%s score=%.6f, mode=%s.", realmId, userId,
                  outcome, scoreValue,
                  tofuLabel);
            rejectWithoutCounting(context, RbaErrorCodes.RBA_REJECTED);
         }
         case MFA, ALLOW -> {
            markForHistory(context, loginContext);
            context.success();
         }
      }
   }

   private void markForHistory(AuthenticationFlowContext context, LoginContext loginContext) {
      context.getAuthenticationSession().setUserSessionNote(RbaEventListenerProvider.FEATURES_NOTE,
            LoginContextCodec.encode(loginContext));
   }

   static LoginContext assemble(String normalizedIp, String rawUserAgent, String browser, String os, String deviceType,
         String countryCode, String asn, String realmId, String userId, Instant now, RttMeasurement rttMeasurement) {

      Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
      values.put(FeatureKey.IP_COUNTRY, countryCode);
      values.put(FeatureKey.IP_ASN, asn);
      values.put(FeatureKey.UA_BROWSER, browser);
      values.put(FeatureKey.UA_DEVICE_TYPE, deviceType);
      values.put(FeatureKey.UA_OS, os);
      values.put(FeatureKey.IP_ADDRESS, normalizedIp);
      values.put(FeatureKey.UA_STRING, rawUserAgent);

      String rttRaw = FeatureValues.UNRESOLVED;
      if (rttMeasurement != null) {
         values.put(FeatureKey.RTT_BUCKET, rttMeasurement.bucket());
         rttRaw = rttMeasurement.raw();
      } else {
         values.put(FeatureKey.RTT_BUCKET, FeatureValues.UNRESOLVED);
      }

      return new LoginContext(new FeatureValues(values), new EventMetadata(realmId, userId, now, rttRaw));
   }

   private void warnIfHistoryWriterMissing(RealmModel realm) {
      String realmId = realm.getId();

      if (WARNED_REALMS.contains(realmId)) {
         return;
      }

      boolean configured = realm.getEventsListenersStream().anyMatch(HISTORY_WRITER_LISTENER::equals);
      if (!configured && WARNED_REALMS.add(realmId)) {
         logger.warnf(
               "RBA History writer listener '%s' is not configured for realm %s. RBA login history will not be collected.",
               HISTORY_WRITER_LISTENER, realmId);
      }
   }

   private void warnIfEventStorageDisabled(RealmModel realm) {
      if (realm.isEventsEnabled()) {
         return;
      }

      if (!EVENTS_DISABLED_WARNED_REALMS.add(realm.getId())) {
         return;
      }

      logger.infof(
            "RBA History realm %s does not save events (Events > User events settings > Save events is off). rba-outcome and rba-decision are not queryable.",
            realm.getName());
   }

   private UserAgentFeatures resolveUserAgent(String rawUserAgent, ScoringGate gate) {
      try {
         UserAgentAnalyzer analyzer = userAgentComponent.getAnalyzer();
         return analyzer.analyze(rawUserAgent);
      } catch (Exception e) {
         logger.error("RBA UserAgent analysis failure", e);
         gate.record(userAgentComponent.source(), "UserAgent analysis execution failed");
         return UserAgentFeatures.unresolved();
      }
   }

   private static void recordOutcome(AuthenticationFlowContext context, RbaOutcome outcome) {
      context.getEvent().detail(OUTCOME_DETAIL, outcome.name());
   }

   private static void rejectWithoutCounting(AuthenticationFlowContext context, String errorCode) {
      context.getEvent().error(errorCode);
      context.forkWithErrorMessage(new FormMessage(Validation.FIELD_PASSWORD, Messages.INVALID_USER));
   }

   private record LoadedStats(GlobalStatsSnapshot snapshot, UserHistory history) {
   }

   private LoadedStats loadStatsSnapshotInTransaction(String realmId, String userId, ReadSet readSet) {
      return transactionRunner.call(innerSession -> {
         EntityManager innerEm = innerSession.getProvider(JpaConnectionProvider.class).getEntityManager();
         GlobalStatsSnapshotLoader innerSnapshotLoader = new GlobalStatsSnapshotLoader(innerEm);
         LoginHistoryReader innerHistoryReader = new LoginHistoryReader(innerEm, maxHistoryRows);

         GlobalStatsSnapshot snap = innerSnapshotLoader.loadSnapshot(realmId, readSet);
         UserHistory hist = snap.window().map(window -> innerHistoryReader.loadUserHistory(realmId, userId, window))
               .orElseGet(UserHistory::empty);
         return new LoadedStats(snap, hist);
      });
   }

   private void reportThrottleAttempt(String key, Instant now, String reason,
         Throwable error, ErrorThrottle throttle) {
      ErrorThrottle.Attempt attempt = throttle.attempt(key, now);
      if (attempt instanceof ErrorThrottle.Attempt.Report report) {
         String message = throttle.formatFailureMessage(key, reason, report);
         logger.error(message, error);
      }
   }

   private void logRecoveryIfAny(String key, ErrorThrottle throttle) {
      throttle.recover(key)
            .ifPresent(recovery -> logger.info(throttle.formatRecoveryMessage(key, recovery)));
   }

   private void handleEscalation(AuthenticationFlowContext context, UserModel user, String realmId,
         String userId, String reason, RbaOutcome outcome, String errorCode) {
      recordOutcome(context, outcome);

      if (user.credentialManager().isConfiguredFor(OTPCredentialModel.TYPE)) {
         logger.debugf("RBA escalation (%s) for realm=%s user=%s (%s). Falling back to MFA challenge.", outcome,
               realmId,
               userId, reason);

         context.getAuthenticationSession().setAuthNote(DECISION_NOTE, RiskDecision.MFA.name());
         context.getEvent().detail(DECISION_DETAIL, RiskDecision.MFA.name());
         context.success();
      } else {
         logger.debugf("RBA escalation (%s) for realm=%s user=%s (%s). Failing closed by denying login.", outcome,
               realmId, userId, reason);
         rejectWithoutCounting(context, errorCode);
      }
   }

   private static String resolveAlias(AuthenticatorConfigModel configuration) {
      if (configuration == null) {
         return "<none>";
      }
      String rawAlias = configuration.getAlias();
      if (rawAlias == null || rawAlias.isBlank()) {
         return "<none>";
      }
      return rawAlias;
   }

   private void logEffectiveStepIfChanged(String realmId, String alias, String executionId, ResolvedStep step) {
      StepObservationTracker.Observation observation = STEP_TRACKER.observe(executionId, step);
      if (observation == StepObservationTracker.Observation.UNCHANGED) {
         return;
      }

      var mainModel = step.scoringModel();
      var tofuPolicy = step.tofuPolicy();
      var mainThresholds = mainModel.thresholds();
      var tofuThresholds = tofuPolicy.scoringModel().thresholds();

      logger.infof(
            "RBA step effective: realm=%s, alias=%s, execution=%s, model=%s, mfa-threshold=%.3f, reject-threshold=%.3f, reject-activated=%s, tofu-mode=%s, tofu-threshold=%d, tofu-risk-threshold-mfa=%.3f",
            realmId, alias, executionId, mainModel.engine().modelId(), mainThresholds.mfaThreshold(),
            mainThresholds.rejectThreshold(), mainThresholds.rejectThresholdEnabled(), tofuPolicy.mode(),
            tofuPolicy.threshold(), tofuThresholds.mfaThreshold());

      if (mainModel.engine() instanceof FnnRiskEngine) {
         logger.warnf(
               "RBA FNN model=FNN is not production-ready for realm=%s, alias=%s. The weights are fitted to another population (thresholds uncalibrated after switching), floor ~500 users, published model is own attack surface. See README warning 'Limits of the bundled FNN model' before enabling.",
               realmId, alias);
      }
      if (rttEnabled) {
         if (mainModel.engine() instanceof FnnRiskEngine) {
            logger.warnf(
                  "RBA RTT rtt-enabled=true for realm=%s, alias=%s, but FNN does not use RTT for scoring. RTT measurements may be collected but do not affect the FNN risk score.",
                  realmId, alias);
         }
         if (mainModel.engine() instanceof SimpleRiskEngine) {
            logger.warnf(
                  "RBA RTT rtt-enabled=true for realm=%s, alias=%s, but SIMPLE does not use RTT for scoring. RTT measurements may be collected but do not affect the risk score.",
                  realmId, alias);
         }
      }
   }

   @Override
   public void action(AuthenticationFlowContext context) {
   }

   @Override
   public boolean requiresUser() {
      return true;
   }

   @Override
   public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
      return true;
   }

   @Override
   public void setRequiredActions(KeycloakSession session, RealmModel model, UserModel user) {
   }

   @Override
   public void close() {
   }
}