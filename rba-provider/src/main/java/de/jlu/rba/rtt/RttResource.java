package de.jlu.rba.rtt;

import java.security.SecureRandom;
import java.util.Map;

import org.keycloak.models.KeycloakSession;

import de.jlu.rba.model.feature.IpAddressNormalizer;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.core.CacheControl;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

public class RttResource {

    private final RttRateLimiter rttRateLimiter;

    private final KeycloakSession session;
    private final SecureRandom random;

    public RttResource(KeycloakSession session, SecureRandom random, RttRateLimiter rttRateLimiter) {
        this.session = session;
        this.random = random;
        this.rttRateLimiter = rttRateLimiter;
    }

    @GET
    @Path("start")
    public Response start() {
        String ip = IpAddressNormalizer.normalize(session.getContext().getConnection().getRemoteAddr());
        if (!IpAddressNormalizer.isResolved(ip)) {
            return gone();
        }
        if (!rttRateLimiter.tryAcquire(RttRateLimitKey.fromIp(ip))) {
            return tooManyRequests();
        }

        String nonce = RttNonce.generate(random);
        long tSend = System.currentTimeMillis();

        RttState state = new RttState(tSend, RttConstants.NO_SAMPLE, ip, 0);
        session.singleUseObjects().put(RttConstants.STATE_KEY_PREFIX + nonce, RttConstants.NONCE_TTL_SECONDS,
                state.toMap());

        return response(Response.ok(nonce));
    }

    @GET
    @Path("{nonce}")
    public Response complete(@PathParam("nonce") String nonce) {
        long tArrival = System.currentTimeMillis();

        String ip = IpAddressNormalizer.normalize(session.getContext().getConnection().getRemoteAddr());
        if (!IpAddressNormalizer.isResolved(ip)) {
            return gone();
        }
        if (!rttRateLimiter.tryAcquire(RttRateLimitKey.fromIp(ip))) {
            return tooManyRequests();
        }
        if (!RttNonce.isWellFormed(nonce)) {
            return gone();
        }

        Map<String, String> rawState = session.singleUseObjects().remove(RttConstants.STATE_KEY_PREFIX + nonce);
        RttState state = RttState.fromMap(rawState);
        if (state == null || state.isChainEnd()) {
            return gone();
        }
        if (!ip.equals(state.ip())) {
            return gone();
        }

        String next = RttNonce.generate(random);
        long tSend = System.currentTimeMillis();
        RttState nextState = state.advance(tArrival, tSend);
        session.singleUseObjects().put(RttConstants.STATE_KEY_PREFIX + next, RttConstants.NONCE_TTL_SECONDS,
                nextState.toMap());

        Response.ResponseBuilder response = Response.ok(next);
        if (nextState.isChainEnd()) {
            response.header(RttConstants.FINAL_HEADER, "true");
        }
        return response(response);
    }

    private Response response(Response.ResponseBuilder builder) {
        CacheControl cacheControl = new CacheControl();
        cacheControl.setNoStore(true);
        cacheControl.setNoCache(true);

        return builder.type(MediaType.TEXT_PLAIN_TYPE).cacheControl(cacheControl).build();
    }

    private Response gone() {
        return response(Response.status(Response.Status.GONE));
    }

    private Response tooManyRequests() {
        return response(Response.status(Response.Status.TOO_MANY_REQUESTS));
    }
}
