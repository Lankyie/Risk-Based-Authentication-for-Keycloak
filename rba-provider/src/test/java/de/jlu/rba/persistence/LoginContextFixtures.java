package de.jlu.rba.persistence;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;

public final class LoginContextFixtures {

   static final String UNRESOLVED = FeatureValues.UNRESOLVED;

   static final String IP_1 = "ip-1";
   static final String IP_2 = "ip-2";
   static final String IP_3 = "ip-3";
   static final String UA_1 = "ua-1";
   static final String UA_2 = "ua-2";
   static final String UA_3 = "ua-3";

   private static final Instant DEFAULT_TS = Instant.parse("2026-03-01T12:00:00Z");

   private LoginContextFixtures() {
   }

   public static Builder builder(String realmId, String userId) {
      return new Builder(realmId, userId);
   }

   static LoginContext login(String realmId, String userId) {
      return builder(realmId, userId).build();
   }

   static LoginContext loginAt(
         String realmId,
         String userId,
         Instant timestamp) {

      return builder(realmId, userId)
            .timestamp(timestamp)
            .build();
   }

   static LoginContext allUnresolved(
         String realmId,
         String userId) {

      return builder(realmId, userId)
            .ip(UNRESOLVED)
            .userAgent(UNRESOLVED)
            .browser(UNRESOLVED)
            .os(UNRESOLVED)
            .deviceType(UNRESOLVED)
            .country(UNRESOLVED)
            .asn(UNRESOLVED)
            .rtt(UNRESOLVED, UNRESOLVED)
            .build();
   }

   static List<LoginContext> statFixtures() {
      return List.of(
            row(
                  "realm-a",
                  "user-1",
                  IP_1,
                  "DE",
                  "asn-1",
                  UA_1,
                  "Firefox",
                  "Windows",
                  "Desktop",
                  "42",
                  "25"),
            row(
                  "realm-a",
                  "user-1",
                  IP_1,
                  "DE",
                  "asn-1",
                  UA_1,
                  "Firefox",
                  "Windows",
                  "Desktop",
                  "38",
                  "25"),
            row(
                  "realm-a",
                  "user-2",
                  IP_2,
                  "DE",
                  "asn-2",
                  UA_1,
                  "Firefox",
                  "Windows",
                  "Desktop",
                  "75",
                  "50"),
            row(
                  "realm-a",
                  "user-2",
                  IP_1,
                  "AT",
                  "asn-1",
                  UA_2,
                  "Chrome",
                  "Linux",
                  "Desktop",
                  "125",
                  "100"),
            row(
                  "realm-a",
                  "user-3",
                  IP_3,
                  UNRESOLVED,
                  "asn-1",
                  UA_2,
                  "Safari",
                  "macOS",
                  "Desktop",
                  UNRESOLVED,
                  UNRESOLVED),
            row(
                  "realm-a",
                  "user-3",
                  UNRESOLVED,
                  "DE",
                  "asn-2",
                  UA_3,
                  "Safari",
                  "macOS",
                  "Mobile",
                  "450",
                  "400"),
            row(
                  "realm-b",
                  "user-1",
                  IP_1,
                  "DE",
                  "asn-1",
                  UA_1,
                  "Firefox",
                  "Windows",
                  "Desktop",
                  "900",
                  "800"));
   }

   private static LoginContext row(
         String realmId,
         String userId,
         String ip,
         String country,
         String asn,
         String userAgent,
         String browser,
         String os,
         String deviceType,
         String rttRaw,
         String rttBucket) {

      return builder(realmId, userId)
            .ip(ip)
            .country(country)
            .asn(asn)
            .userAgent(userAgent)
            .browser(browser)
            .os(os)
            .deviceType(deviceType)
            .rtt(rttRaw, rttBucket)
            .build();
   }

   public static final class Builder {

      private final String realmId;
      private final String userId;

      private String ip = IP_1;
      private String userAgent = UA_1;
      private String browser = "Firefox";
      private String os = "Linux";
      private String deviceType = "Desktop";
      private String country = "GB";
      private String asn = "asn-1";
      private String rttRaw = UNRESOLVED;
      private String rttBucket = UNRESOLVED;
      private Instant timestamp = DEFAULT_TS;

      private Builder(String realmId, String userId) {
         this.realmId = realmId;
         this.userId = userId;
      }

      public Builder ip(String value) {
         this.ip = value;
         return this;
      }

      public Builder userAgent(String value) {
         this.userAgent = value;
         return this;
      }

      public Builder browser(String value) {
         this.browser = value;
         return this;
      }

      public Builder os(String value) {
         this.os = value;
         return this;
      }

      public Builder deviceType(String value) {
         this.deviceType = value;
         return this;
      }

      public Builder country(String value) {
         this.country = value;
         return this;
      }

      public Builder asn(String value) {
         this.asn = value;
         return this;
      }

      public Builder rtt(String raw, String bucket) {
         this.rttRaw = raw;
         this.rttBucket = bucket;
         return this;
      }

      public Builder timestamp(Instant value) {
         this.timestamp = value;
         return this;
      }

      public LoginContext build() {
         Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

         values.put(FeatureKey.IP_ADDRESS, ip);
         values.put(FeatureKey.IP_COUNTRY, country);
         values.put(FeatureKey.IP_ASN, asn);
         values.put(FeatureKey.UA_STRING, userAgent);
         values.put(FeatureKey.UA_BROWSER, browser);
         values.put(FeatureKey.UA_OS, os);
         values.put(FeatureKey.UA_DEVICE_TYPE, deviceType);
         values.put(FeatureKey.RTT_BUCKET, rttBucket);

         return new LoginContext(
               new FeatureValues(values),
               new EventMetadata(
                     realmId,
                     userId,
                     timestamp,
                     rttRaw));
      }
   }
}