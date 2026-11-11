package de.jlu.rba.rtt;

import org.keycloak.models.KeycloakSession;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.CacheControl;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

public class RttResource {

    private static final String PLACEHOLDER_NONCE = "placeholder";

    private final KeycloakSession session;

    public RttResource(KeycloakSession session) {
        this.session = session;
    }

    @GET
    @Path("start")
    public Response start() {
        return response(Response.ok(PLACEHOLDER_NONCE));
    }

    @GET
    @Path("{nonce}")
    public Response complete(@PathParam("nonce") String nonce) {
        return response(Response.status(Response.Status.GONE));
    }

    private Response response(Response.ResponseBuilder builder) {
        CacheControl cacheControl = new CacheControl();
        cacheControl.setNoStore(true);
        cacheControl.setNoCache(true);

        return builder.type(MediaType.TEXT_PLAIN_TYPE).cacheControl(cacheControl).build();
    }
}
