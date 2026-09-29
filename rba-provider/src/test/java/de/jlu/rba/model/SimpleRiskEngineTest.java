package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import de.jlu.rba.persistence.LoginContextFixtures;

class SimpleRiskEngineTest {

        private static final double EXACT = 1.0e-12;

        private static final String IP_1 = "203.0.113.10";
        private static final String IP_2 = "198.51.100.20";
        private static final String UA_1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0";
        private static final String UA_2 = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

        private static final EventMetadata METADATA = LoginContextFixtures.builder("realm-a", "user-a").build()
                        .metadata();

        private final SimpleRiskEngine engine = new SimpleRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));

        @Test
        void rejectsNullWeightings() {
                assertThrows(NullPointerException.class, () -> new SimpleRiskEngine(null));
        }

        @Test
        void rejectsEmptyWeightings() {
                FeatureWeightings empty = FeatureWeightings.of(Map.of());

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> new SimpleRiskEngine(empty));

                assertEquals(
                                "RBA: SimpleRiskEngine: none of the configured features "
                                                + "is part of the SIMPLE model [IP_ADDRESS, UA_STRING]",
                                exception.getMessage());
        }

        @Test
        void rejectsWeightingsWithoutSimpleModelFeature() {
                Map<FeatureKey, Map<FeatureKey, Double>> weights = new LinkedHashMap<>();
                weights.put(
                                FeatureKey.RTT_BUCKET,
                                Map.of(FeatureKey.RTT_BUCKET, 1.0));

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> new SimpleRiskEngine(FeatureWeightings.of(weights)));

                assertTrue(exception.getMessage().contains(
                                "none of the configured features is part of the SIMPLE model"));
                assertTrue(exception.getMessage().contains("IP_ADDRESS"));
                assertTrue(exception.getMessage().contains("UA_STRING"));
        }

        @Test
        void configuredRttIsIgnoredBySimpleModel() {
                SimpleRiskEngine withRtt = new SimpleRiskEngine(FeatureWeightingsFactory.defaultWeightings(true));

                Map<FeatureKey, String> current = with(baseline(), FeatureKey.RTT_BUCKET, "990");

                assertScore(0.0, withRtt.score(context(current), history(baseline())));
        }

        @Test
        void configuredRttDoesNotChangeSimpleModelDivisor() {
                SimpleRiskEngine withRtt = new SimpleRiskEngine(FeatureWeightingsFactory.defaultWeightings(true));

                Map<FeatureKey, String> newIp = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                Map<FeatureKey, String> newUa = with(baseline(), FeatureKey.UA_STRING, UA_2);

                Map<FeatureKey, String> newRtt = with(baseline(), FeatureKey.RTT_BUCKET, "990");

                Map<FeatureKey, String> newIpAndRtt = with(newIp, FeatureKey.RTT_BUCKET, "990");

                assertScore(0.5, withRtt.score(context(newIp), history(baseline())));
                assertScore(0.5, withRtt.score(context(newUa), history(baseline())));
                assertScore(0.0, withRtt.score(context(newRtt), history(baseline())));
                assertScore(0.5, withRtt.score(context(newIpAndRtt), history(baseline())));
        }

        @Test
        void rejectsNullLoginContext() {
                assertThrows(
                                NullPointerException.class,
                                () -> engine.score(null, UserHistory.empty()));
        }

        @Test
        void rejectsNullUserHistory() {
                assertThrows(
                                NullPointerException.class,
                                () -> engine.score(context(baseline()), null));
        }

        @Test
        void emptyHistoryIsMaximumRisk() {
                assertScore(
                                1.0,
                                engine.score(context(baseline()), UserHistory.empty()));
        }

        @Test
        void fullyKnownContextIsZeroRisk() {
                assertScore(
                                0.0,
                                engine.score(context(baseline()), history(baseline())));
        }

        @Test
        void newIpWithKnownUaIsHalf() {
                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                assertScore(
                                0.5,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void knownIpWithNewUaIsHalf() {
                Map<FeatureKey, String> current = with(baseline(), FeatureKey.UA_STRING, UA_2);

                assertScore(
                                0.5,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void newIpAndNewUaIsFullRisk() {
                Map<FeatureKey, String> current = with(
                                with(baseline(), FeatureKey.IP_ADDRESS, IP_2),
                                FeatureKey.UA_STRING,
                                UA_2);

                assertScore(
                                1.0,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void knownAsnAndCountryDoNotSoftenNewIp() {
                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                assertScore(
                                0.5,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void newAsnAndCountryDoNotRaiseRiskForKnownIp() {
                Map<FeatureKey, String> current = with(
                                with(baseline(), FeatureKey.IP_ASN, "asn-999"),
                                FeatureKey.IP_COUNTRY,
                                "KP");

                assertScore(
                                0.0,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void knownBrowserOsAndDeviceDoNotSoftenNewUa() {
                Map<FeatureKey, String> current = with(baseline(), FeatureKey.UA_STRING, UA_2);

                assertScore(
                                0.5,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void newBrowserOsAndDeviceDoNotRaiseRiskForKnownUa() {
                Map<FeatureKey, String> current = with(
                                with(
                                                with(
                                                                baseline(),
                                                                FeatureKey.UA_BROWSER,
                                                                "Chrome.126"),
                                                FeatureKey.UA_OS,
                                                "Linux"),
                                FeatureKey.UA_DEVICE_TYPE,
                                "Mobile");

                assertScore(
                                0.0,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void unresolvedCurrentValueNeverMatchesUnresolvedHistory() {
                Map<FeatureKey, String> unresolvedIp = with(
                                baseline(),
                                FeatureKey.IP_ADDRESS,
                                FeatureValues.UNRESOLVED);

                assertScore(
                                0.5,
                                engine.score(
                                                context(unresolvedIp),
                                                history(unresolvedIp, unresolvedIp, unresolvedIp)));
        }

        @Test
        void unresolvedUaNeverMatchesUnresolvedHistory() {
                Map<FeatureKey, String> unresolvedUa = with(
                                baseline(),
                                FeatureKey.UA_STRING,
                                FeatureValues.UNRESOLVED);

                assertScore(
                                0.5,
                                engine.score(
                                                context(unresolvedUa),
                                                history(unresolvedUa, unresolvedUa)));
        }

        @Test
        void fullyUnresolvedContextIsFullRiskEvenWithRichHistory() {
                Map<FeatureKey, String> unresolved = new EnumMap<>(FeatureKey.class);

                for (FeatureKey key : FeatureKey.values()) {
                        unresolved.put(key, FeatureValues.UNRESOLVED);
                }

                assertScore(
                                1.0,
                                engine.score(
                                                context(unresolved),
                                                history(baseline(), unresolved)));
        }

        @Test
        void uaStringIsComparedInAggregateForm() {
                assertNotEquals(
                                UA_1,
                                FeatureKey.UA_STRING.toAggregateValue(UA_1),
                                "precondition: UA_STRING must have a surrogate aggregate form");

                UserHistory.Builder builder = new UserHistory.Builder();
                Map<FeatureKey, String> rawRow = aggregate(baseline());
                rawRow.put(FeatureKey.UA_STRING, UA_1);
                builder.addRow(rawRow);

                assertScore(
                                0.5,
                                engine.score(context(baseline()), builder.build(1)));
        }

        @Test
        void surrogateOfCurrentUaMatchesStoredSurrogate() {
                assertScore(
                                0.0,
                                engine.score(context(baseline()), history(baseline())));
        }

        @Test
        void valueSeenUnderOtherFeatureDoesNotCount() {
                Map<FeatureKey, String> stored = with(baseline(), FeatureKey.IP_COUNTRY, IP_2);

                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                assertScore(
                                0.5,
                                engine.score(context(current), history(stored)));
        }

        @Test
        void nearMatchesAreNotMatches() {
                for (String variant : List.of(
                                IP_1 + " ",
                                " " + IP_1,
                                IP_1 + ".",
                                "203.0.113.010",
                                "::ffff:" + IP_1)) {

                        Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, variant);

                        assertScore(
                                        0.5,
                                        engine.score(context(current), history(baseline())),
                                        "variant: '" + variant + "'");
                }
        }

        @Test
        void uaCaseDifferenceIsNotAMatch() {
                Map<FeatureKey, String> current = with(
                                baseline(),
                                FeatureKey.UA_STRING,
                                UA_1.toLowerCase());

                assertScore(
                                0.5,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void emptyStringIsAValueNotASentinel() {
                Map<FeatureKey, String> empty = with(baseline(), FeatureKey.IP_ADDRESS, "");

                assertScore(
                                0.0,
                                engine.score(context(empty), history(empty)));

                assertScore(
                                0.5,
                                engine.score(context(empty), history(baseline())));
        }

        @Test
        void frequencyDoesNotMatter() {
                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                List<Map<FeatureKey, String>> rows = new ArrayList<>();

                for (int i = 0; i < 1_000; i++) {
                        rows.add(baseline());
                }

                rows.add(current);

                assertScore(
                                0.0,
                                engine.score(context(current), history(rows)));
        }

        @Test
        void matchesAnywhereInHistoryNotOnlyTheLatestRow() {
                Map<FeatureKey, String> old = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                Map<FeatureKey, String> latest = with(baseline(), FeatureKey.UA_STRING, UA_2);

                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                assertScore(
                                0.0,
                                engine.score(context(current), history(old, latest)));
        }

        @Test
        void featuresMayMatchInDifferentRows() {
                Map<FeatureKey, String> ipRow = with(baseline(), FeatureKey.UA_STRING, UA_2);

                Map<FeatureKey, String> uaRow = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                assertScore(
                                0.0,
                                engine.score(context(baseline()), history(ipRow, uaRow)));
        }

        @Test
        void totalLoginsWithoutLoadedRowsIsStillFullRisk() {
                assertScore(
                                1.0,
                                engine.score(
                                                context(baseline()),
                                                new UserHistory.Builder().build(50)));
        }

        @Test
        void truncationDoesNotChangeTheScore() {
                UserHistory.Builder builder = new UserHistory.Builder().setTruncated(true);

                builder.addRow(aggregate(baseline()));

                UserHistory truncated = builder.build(10_000);

                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                assertScore(
                                0.5,
                                engine.score(context(current), truncated));

                assertTrue(truncated.isTruncated());
        }

        @Test
        void rttIsIgnoredEvenWhenItIsPresentInCurrentContext() {
                Map<FeatureKey, String> current = with(baseline(), FeatureKey.RTT_BUCKET, "990");

                assertScore(
                                0.0,
                                engine.score(context(current), history(baseline())));
        }

        @Test
        void singleFeatureWeightingsOnlyInspectThatFeature() {
                Map<FeatureKey, Map<FeatureKey, Double>> weights = new LinkedHashMap<>();

                weights.put(
                                FeatureKey.UA_STRING,
                                Map.of(
                                                FeatureKey.UA_STRING, 0.5387,
                                                FeatureKey.UA_BROWSER, 0.2680,
                                                FeatureKey.UA_OS, 0.1882,
                                                FeatureKey.UA_DEVICE_TYPE, 0.0051));

                SimpleRiskEngine uaOnly = new SimpleRiskEngine(FeatureWeightings.of(weights));

                Map<FeatureKey, String> newIp = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                Map<FeatureKey, String> newUa = with(baseline(), FeatureKey.UA_STRING, UA_2);

                assertScore(
                                0.0,
                                uaOnly.score(context(newIp), history(baseline())));

                assertScore(
                                1.0,
                                uaOnly.score(context(newUa), history(baseline())));
        }

        @Test
        void subfeatureWeightsHaveNoInfluence() {
                Map<FeatureKey, Map<FeatureKey, Double>> skewed = new LinkedHashMap<>();

                skewed.put(
                                FeatureKey.IP_ADDRESS,
                                Map.of(
                                                FeatureKey.IP_ADDRESS, 0.0,
                                                FeatureKey.IP_ASN, 0.0,
                                                FeatureKey.IP_COUNTRY, 1.0));

                skewed.put(
                                FeatureKey.UA_STRING,
                                Map.of(
                                                FeatureKey.UA_STRING, 1.0,
                                                FeatureKey.UA_BROWSER, 0.0,
                                                FeatureKey.UA_OS, 0.0,
                                                FeatureKey.UA_DEVICE_TYPE, 0.0));

                SimpleRiskEngine skewedEngine = new SimpleRiskEngine(FeatureWeightings.of(skewed));

                for (Map<FeatureKey, String> current : scenarios()) {
                        for (UserHistory history : List.of(UserHistory.empty(), history(baseline()))) {

                                assertScore(
                                                engine.score(context(current), history).value(),
                                                skewedEngine.score(context(current), history),
                                                "scenario: " + current);
                        }
                }
        }

        @Test
        void defaultScaleIsExactlyZeroHalfOne() {
                Set<Double> observed = new HashSet<>();

                for (Map<FeatureKey, String> current : scenarios()) {
                        for (UserHistory history : List.of(UserHistory.empty(), history(baseline()))) {

                                double value = engine.score(context(current), history).value();

                                assertTrue(
                                                Double.isFinite(value),
                                                "non-finite score for " + current);

                                observed.add(value);
                        }
                }

                assertEquals(Set.of(0.0, 0.5, 1.0), observed);
        }

        @Test
        void scoringIsRepeatableAndDoesNotMutateHistory() {
                UserHistory history = history(baseline());

                Map<FeatureKey, String> current = with(baseline(), FeatureKey.IP_ADDRESS, IP_2);

                double first = engine.score(context(current), history).value();

                for (int i = 0; i < 100; i++) {
                        assertScore(
                                        first,
                                        engine.score(context(current), history));
                }

                assertEquals(1, history.loadedRows());
                assertEquals(
                                0,
                                history.countValueFrequencyInUserHistory(
                                                FeatureKey.IP_ADDRESS,
                                                IP_2));
        }

        @Test
        void engineIsIndependentOfWeightingsIterationOrder() {
                Map<FeatureKey, Map<FeatureKey, Double>> reversed = new LinkedHashMap<>();

                reversed.put(
                                FeatureKey.UA_STRING,
                                Map.of(
                                                FeatureKey.UA_STRING, 0.5387,
                                                FeatureKey.UA_BROWSER, 0.2680,
                                                FeatureKey.UA_OS, 0.1882,
                                                FeatureKey.UA_DEVICE_TYPE, 0.0051));

                reversed.put(
                                FeatureKey.IP_ADDRESS,
                                Map.of(
                                                FeatureKey.IP_ADDRESS, 0.6,
                                                FeatureKey.IP_ASN, 0.3,
                                                FeatureKey.IP_COUNTRY, 0.1));

                SimpleRiskEngine reversedEngine = new SimpleRiskEngine(FeatureWeightings.of(reversed));

                for (Map<FeatureKey, String> current : scenarios()) {
                        assertScore(
                                        engine.score(
                                                        context(current),
                                                        history(baseline())).value(),
                                        reversedEngine.score(
                                                        context(current),
                                                        history(baseline())),
                                        "scenario: " + current);
                }
        }

        @Test
        void rejectsWeightingsContainingOnlyRtt() {
                Map<FeatureKey, Map<FeatureKey, Double>> weights = new LinkedHashMap<>();
                weights.put(
                                FeatureKey.RTT_BUCKET,
                                Map.of(FeatureKey.RTT_BUCKET, 1.0));

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> new SimpleRiskEngine(FeatureWeightings.of(weights)));

                assertEquals(
                                "RBA: SimpleRiskEngine: none of the configured features "
                                                + "is part of the SIMPLE model [IP_ADDRESS, UA_STRING]",
                                exception.getMessage());
        }

        private static List<Map<FeatureKey, String>> scenarios() {
                return List.of(
                                baseline(),
                                with(baseline(), FeatureKey.IP_ADDRESS, IP_2),
                                with(baseline(), FeatureKey.UA_STRING, UA_2),
                                with(
                                                with(baseline(), FeatureKey.IP_ADDRESS, IP_2),
                                                FeatureKey.UA_STRING,
                                                UA_2),
                                with(
                                                baseline(),
                                                FeatureKey.IP_ADDRESS,
                                                FeatureValues.UNRESOLVED),
                                with(
                                                baseline(),
                                                FeatureKey.UA_STRING,
                                                FeatureValues.UNRESOLVED),
                                with(
                                                with(
                                                                baseline(),
                                                                FeatureKey.IP_ASN,
                                                                "asn-999"),
                                                FeatureKey.UA_OS,
                                                "Linux"));
        }

        private static Map<FeatureKey, String> baseline() {
                Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

                for (FeatureKey key : FeatureKey.values()) {
                        values.put(key, "value-" + key.name());
                }

                values.put(FeatureKey.IP_ADDRESS, IP_1);
                values.put(FeatureKey.IP_ASN, "asn-1");
                values.put(FeatureKey.IP_COUNTRY, "DE");
                values.put(FeatureKey.UA_STRING, UA_1);
                values.put(FeatureKey.UA_BROWSER, "Firefox.120");
                values.put(FeatureKey.UA_OS, "Windows.10");
                values.put(FeatureKey.UA_DEVICE_TYPE, "Desktop");
                values.put(FeatureKey.RTT_BUCKET, "20");

                return values;
        }

        private static Map<FeatureKey, String> with(
                        Map<FeatureKey, String> base,
                        FeatureKey key,
                        String value) {

                Map<FeatureKey, String> copy = new EnumMap<>(base);

                copy.put(key, value);
                return copy;
        }

        private static Map<FeatureKey, String> aggregate(
                        Map<FeatureKey, String> raw) {

                Map<FeatureKey, String> result = new EnumMap<>(FeatureKey.class);

                for (Map.Entry<FeatureKey, String> entry : raw.entrySet()) {
                        String value = entry.getValue();

                        result.put(
                                        entry.getKey(),
                                        FeatureValues.UNRESOLVED.equals(value)
                                                        ? value
                                                        : entry.getKey().toAggregateValue(value));
                }

                return result;
        }

        @SafeVarargs
        private static UserHistory history(
                        Map<FeatureKey, String>... rows) {

                return history(List.of(rows));
        }

        private static UserHistory history(
                        List<Map<FeatureKey, String>> rows) {

                UserHistory.Builder builder = new UserHistory.Builder();

                for (Map<FeatureKey, String> row : rows) {
                        builder.addRow(aggregate(row));
                }

                return builder.build(rows.size());
        }

        private static LoginContext context(
                        Map<FeatureKey, String> values) {

                return new LoginContext(
                                new FeatureValues(values),
                                METADATA);
        }

        private static void assertScore(
                        double expected,
                        RiskScore actual) {

                assertScore(expected, actual, "");
        }

        private static void assertScore(
                        double expected,
                        RiskScore actual,
                        String message) {

                assertEquals(
                                expected,
                                actual.value(),
                                EXACT,
                                message);
        }
}