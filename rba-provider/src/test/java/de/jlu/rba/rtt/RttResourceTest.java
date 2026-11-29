package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.security.SecureRandom;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.common.ClientConnection;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import de.jlu.rba.model.feature.IpAddressNormalizer;
import jakarta.ws.rs.core.Response;

class RttResourceTest {

        private static final String IP = "192.0.2.1";
        private static final String NONCE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq";

        private ClientConnection connection;

        private KeycloakSession session;
        private SingleUseObjectProvider singleUseObjects;
        private RttResource resource;

        @BeforeEach
        void setUp() {
                session = mock(KeycloakSession.class);
                KeycloakContext context = mock(KeycloakContext.class);
                connection = mock(ClientConnection.class);
                singleUseObjects = mock(SingleUseObjectProvider.class);

                when(session.getContext()).thenReturn(context);
                when(context.getConnection()).thenReturn(connection);
                when(connection.getRemoteAddr()).thenReturn(IP);
                when(session.singleUseObjects()).thenReturn(singleUseObjects);

                RttRateLimiter rateLimiter = new RttRateLimiter(
                                RttConstants.RATE_LIMIT_MAX_ENTRIES,
                                RttConstants.RATE_LIMIT_CAPACITY,
                                RttConstants.RATE_LIMIT_TOKENS_PER_MINUTE);

                resource = new RttResource(session, new SecureRandom(), rateLimiter);
        }

        @Test
        void startNeverSetsFinalHeader() {
                Response response = resource.start();

                assertEquals(200, response.getStatus());
                assertNotNull(response.getEntity());
                assertNull(response.getHeaderString(RttConstants.FINAL_HEADER));

                verify(singleUseObjects).put(
                                anyString(),
                                anyLong(),
                                anyMap());
        }

        @Test
        void completeDoesNotSetFinalHeaderBeforeLastRound() {
                RttState state = new RttState(
                                System.currentTimeMillis() - 100,
                                RttConstants.NO_SAMPLE,
                                IpAddressNormalizer.normalize(IP),
                                0);

                when(singleUseObjects.remove(RttConstants.STATE_KEY_PREFIX + NONCE))
                                .thenReturn(state.toMap());

                Response response = resource.complete(NONCE);

                assertEquals(200, response.getStatus());
                assertNotNull(response.getEntity());
                assertNull(response.getHeaderString(RttConstants.FINAL_HEADER));

                verify(singleUseObjects).put(
                                anyString(),
                                anyLong(),
                                anyMap());
        }

        @Test
        void completeSetsFinalHeaderWhenNextStateEndsChain() {
                RttState state = new RttState(
                                System.currentTimeMillis() - 100,
                                RttConstants.NO_SAMPLE,
                                IpAddressNormalizer.normalize(IP),
                                RttConstants.RTT_MAX_ROUNDS - 1);

                when(singleUseObjects.remove(RttConstants.STATE_KEY_PREFIX + NONCE))
                                .thenReturn(state.toMap());

                Response response = resource.complete(NONCE);

                assertEquals(200, response.getStatus());
                assertNotNull(response.getEntity());
                assertEquals("true", response.getHeaderString(RttConstants.FINAL_HEADER));

                verify(singleUseObjects).put(
                                anyString(),
                                anyLong(),
                                anyMap());
        }

        @Test
        void requestFromDifferentIpConsumesNonceAndReturnsGone() {
                RttState state = new RttState(
                                System.currentTimeMillis() - 100,
                                RttConstants.NO_SAMPLE,
                                IpAddressNormalizer.normalize("192.0.2.2"),
                                1);

                when(singleUseObjects.remove(RttConstants.STATE_KEY_PREFIX + NONCE))
                                .thenReturn(state.toMap());

                Response response = resource.complete(NONCE);

                assertEquals(410, response.getStatus());

                verify(singleUseObjects).remove(RttConstants.STATE_KEY_PREFIX + NONCE);
                verify(singleUseObjects, never()).put(anyString(), anyLong(), anyMap());
        }

        @Test
        void malformedNonceDoesNotAccessStore() {
                Response response = resource.complete("invalid.nonce");

                assertEquals(410, response.getStatus());

                verifyNoInteractions(singleUseObjects);
                verify(session, never()).singleUseObjects();
        }

        @Test
        void unresolvedIpDoesNotAccessStore() {
                when(connection.getRemoteAddr()).thenReturn("not-an-ip");

                Response response = resource.complete(NONCE);

                assertEquals(410, response.getStatus());

                verifyNoInteractions(singleUseObjects);
                verify(session, never()).singleUseObjects();
        }

        @Test
        void chainEndReturnsGoneWithoutCreatingSuccessor() {
                RttState state = new RttState(
                                System.currentTimeMillis() - 100,
                                RttConstants.NO_SAMPLE,
                                IpAddressNormalizer.normalize(IP),
                                RttConstants.RTT_MAX_ROUNDS);

                when(singleUseObjects.remove(RttConstants.STATE_KEY_PREFIX + NONCE))
                                .thenReturn(state.toMap());

                Response response = resource.complete(NONCE);

                assertEquals(410, response.getStatus());

                verify(singleUseObjects).remove(RttConstants.STATE_KEY_PREFIX + NONCE);
                verify(singleUseObjects, never()).put(anyString(), anyLong(), anyMap());
        }
}