package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.keycloak.provider.ProviderConfigProperty;

import de.jlu.rba.TestConfigScope;
import de.jlu.rba.model.decision.TofuMode;

class RbaAuthenticatorFactoryConfigPropertiesTest {

        private static final List<String> EXPECTED_KEYS = List.of(
                        RiskStepSettings.KEY_MODEL,
                        RiskStepSettings.KEY_THRESHOLD_MFA,
                        RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED,
                        RiskStepSettings.KEY_THRESHOLD_REJECT,
                        RiskStepSettings.KEY_TOFU_MODE,
                        RiskStepSettings.KEY_TOFU_THRESHOLD,
                        RiskStepSettings.KEY_TOFU_THRESHOLD_MFA);

        @Test
        void isConfigurableAndReturnsUnmodifiableSevenProperties() {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                assertTrue(factory.isConfigurable());

                List<ProviderConfigProperty> props = factory.getConfigProperties();
                assertEquals(7, props.size());

                List<String> actualNames = props.stream()
                                .map(ProviderConfigProperty::getName)
                                .toList();
                assertEquals(EXPECTED_KEYS, actualNames);

                assertThrows(
                                UnsupportedOperationException.class,
                                () -> props.add(new ProviderConfigProperty()));
        }

        @Test
        void listOptionsMatchEnumValues() {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());
                Map<String, ProviderConfigProperty> byName = indexByName(factory.getConfigProperties());

                assertEquals(
                                Arrays.stream(EngineKind.values()).map(Enum::name).toList(),
                                byName.get(RiskStepSettings.KEY_MODEL).getOptions());
                assertEquals(
                                Arrays.stream(TofuMode.values()).map(Enum::name).toList(),
                                byName.get(RiskStepSettings.KEY_TOFU_MODE).getOptions());
        }

        @Test
        void labelsAndHelpTextsContainNoColons() {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                for (ProviderConfigProperty prop : factory.getConfigProperties()) {
                        assertFalse(
                                        prop.getLabel() != null && prop.getLabel().contains(":"),
                                        () -> "Colon in label for " + prop.getName() + ": " + prop.getLabel());
                        assertFalse(
                                        prop.getHelpText() != null && prop.getHelpText().contains(":"),
                                        () -> "Colon in helpText for " + prop.getName() + ": " + prop.getHelpText());
                }
        }

        @Test
        void spiKeysNoLongerChangeDefaultsAndRoundTripThroughBuiltInDefaults() {
                TestConfigScope spiConfig = new TestConfigScope()
                                .with(RiskStepSettings.KEY_MODEL, "FNN")
                                .with(RiskStepSettings.KEY_THRESHOLD_MFA, "0.4")
                                .with(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "true")
                                .with(RiskStepSettings.KEY_THRESHOLD_REJECT, "0.9")
                                .with(RiskStepSettings.KEY_TOFU_MODE, "LOG_AND_ALLOW")
                                .with(RiskStepSettings.KEY_TOFU_THRESHOLD, "5")
                                .with(RiskStepSettings.KEY_TOFU_THRESHOLD_MFA, "0.6");

                RbaAuthenticatorFactory factory = initializedFactory(spiConfig);
                Map<String, ProviderConfigProperty> byName = indexByName(factory.getConfigProperties());

                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.engine().name()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_MODEL).getDefaultValue()));
                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.thresholds().mfaThreshold()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_THRESHOLD_MFA).getDefaultValue()));
                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.thresholds()
                                                .rejectThresholdEnabled()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED)
                                                .getDefaultValue()));
                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.thresholds().rejectThreshold()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_THRESHOLD_REJECT).getDefaultValue()));
                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.tofuMode().name()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_TOFU_MODE).getDefaultValue()));
                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.tofuThreshold()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_TOFU_THRESHOLD).getDefaultValue()));
                assertEquals(
                                String.valueOf(RiskStepSettings.BUILT_IN_DEFAULTS.tofuThresholds().mfaThreshold()),
                                String.valueOf(byName.get(RiskStepSettings.KEY_TOFU_THRESHOLD_MFA).getDefaultValue()));

                Map<String, String> formValues = new LinkedHashMap<>();
                for (ProviderConfigProperty prop : factory.getConfigProperties()) {
                        Object defaultValue = prop.getDefaultValue();
                        if (defaultValue != null) {
                                formValues.put(prop.getName(), defaultValue.toString());
                        }
                }

                RiskStepSettings roundTripped = RiskStepSettings.parse(
                                formValues::get,
                                RiskStepSettings.BUILT_IN_DEFAULTS);

                assertEquals(RiskStepSettings.BUILT_IN_DEFAULTS, roundTripped);
        }

        private static RbaAuthenticatorFactory initializedFactory(TestConfigScope config) {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();
                factory.init(config);
                return factory;
        }

        private static Map<String, ProviderConfigProperty> indexByName(List<ProviderConfigProperty> props) {
                return props.stream().collect(Collectors.toMap(ProviderConfigProperty::getName, p -> p));
        }
}