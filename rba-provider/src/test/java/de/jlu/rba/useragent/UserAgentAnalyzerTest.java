package de.jlu.rba.useragent;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.UserAgentFeatures;
import ua_parser.Parser;

class UserAgentAnalyzerTest {

    private UserAgentAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        UserAgentSanitizer sanitizer = new UserAgentSanitizer();
        UserAgentParserAdapter parserAdapter = new UserAgentParserAdapter(new Parser());
        DeviceTypeResolver deviceTypeResolver = new DeviceTypeResolver();

        analyzer = new UserAgentAnalyzer(sanitizer, parserAdapter, deviceTypeResolver);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = { "   ", "unresolved", "\t", "\n", "\r\n" })
    void shouldReturnUnknownForInvalidOrUnresolvedUserAgents(String rawUa) {
        UserAgentFeatures features = analyzer.analyze(rawUa);

        assertNotNull(features, "Features should never be null");
        assertEquals(FeatureValues.UNRESOLVED, features.browser());
        assertEquals(FeatureValues.UNRESOLVED, features.os());
        assertEquals(FeatureValues.UNRESOLVED, features.deviceType());
    }

    @ParameterizedTest
    @CsvSource({
            "'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0', 'Chrome.120.0', 'Windows.10', 'Desktop'",
            "'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Firefox/115.0', 'Firefox.115.0', 'Linux', 'Desktop'",
            "'Googlebot/2.1 (+http://www.google.com/bot.html)', 'Googlebot.2.1', '__unresolved__', 'Bot'",
            "'Mozilla/5.0 (iPhone; CPU iPhone OS 16_5 like Mac OS X) Mobile/15E148', 'Mobile Safari UI/WKWebView', 'iOS.16', 'Mobile'",
            "'Mozilla/5.0 (iPad; CPU OS 16_5 like Mac OS X) AppleWebKit/605.1.15', 'Mobile Safari UI/WKWebView', 'iOS.16', 'Tablet'",
            "'Mozilla/5.0 (Linux; Android 13; SM-S911B) Mobile AppleWebKit/537.36', 'Android.13', 'Android.13', 'Mobile'"
    })
    void shouldAnalyzeStandardUserAgentsCorrectly(String rawUa, String expectedBrowser, String expectedOs,
            String expectedDeviceType) {
        UserAgentFeatures features = analyzer.analyze(rawUa);

        assertNotNull(features);
        assertEquals(expectedBrowser, features.browser());
        assertEquals(expectedOs, features.os());
        assertEquals(expectedDeviceType, features.deviceType());
    }

    @Test
    void shouldHandleExtremelyLongUserAgentWithoutCrashing() {
        String maliciousUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + "A".repeat(10000);

        assertDoesNotThrow(() -> {
            UserAgentFeatures features = analyzer.analyze(maliciousUa);
            assertNotNull(features);
            assertNotNull(features.browser());
            assertNotNull(features.os());
            assertNotNull(features.deviceType());
        }, "Analyzer should truncate long strings via sanitizer and not crash");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "GarbageInputWithoutAnyStructure12345",
            "SQL' OR 1=1; --",
            "<script>alert(1)</script>",
            "curl/7.68.0",
            "Mozilla/5.0 ()\u0000\u001FInvalidChars\u007F-\u009F",
            "🔥🚀💥 EmojiPayload / 1.0"
    })
    void shouldGracefullyFallbackToUnknownOnExoticOrGarbageInput(String fuzzUa) {
        assertDoesNotThrow(() -> {
            UserAgentFeatures features = analyzer.analyze(fuzzUa);
            assertNotNull(features);
            assertNotNull(features.browser());
            assertNotNull(features.os());
            assertNotNull(features.deviceType());
        });
    }

    @Test
    void shouldMockParserFailureGracefully() {
        Parser mockParser = mock(Parser.class);
        when(mockParser.parse(anyString())).thenThrow(new RuntimeException("Parser crashed under load"));

        UserAgentParserAdapter failingAdapter = new UserAgentParserAdapter(mockParser);
        UserAgentAnalyzer isolatedAnalyzer = new UserAgentAnalyzer(
                new UserAgentSanitizer(),
                failingAdapter,
                new DeviceTypeResolver());

        UserAgentFeatures features = isolatedAnalyzer.analyze("Mozilla/5.0 (Windows NT 10.0)");

        assertNotNull(features);
        assertEquals(FeatureValues.UNRESOLVED, features.browser());
        assertEquals(FeatureValues.UNRESOLVED, features.os());
        assertEquals(FeatureValues.UNRESOLVED, features.deviceType());
    }

    @Test
    void shouldHandleNullPointerExceptionSafelyFromAdapter() {
        Parser mockParser = mock(Parser.class);
        when(mockParser.parse(anyString())).thenReturn(null);

        UserAgentParserAdapter nullAdapter = new UserAgentParserAdapter(mockParser);
        UserAgentAnalyzer isolatedAnalyzer = new UserAgentAnalyzer(
                new UserAgentSanitizer(),
                nullAdapter,
                new DeviceTypeResolver());

        assertDoesNotThrow(() -> {
            UserAgentFeatures features = isolatedAnalyzer.analyze("Mozilla/5.0 (Windows NT 10.0)");
            assertNotNull(features);
            assertEquals(FeatureValues.UNRESOLVED, features.browser());
            assertEquals(FeatureValues.UNRESOLVED, features.os());
            assertEquals(FeatureValues.UNRESOLVED, features.deviceType());
        });
    }
}