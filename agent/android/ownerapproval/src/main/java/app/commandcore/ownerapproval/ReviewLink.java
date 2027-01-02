package app.commandcore.ownerapproval;

import java.net.URI;
import com.google.gson.JsonParser;
import java.util.regex.Pattern;

/** Exact-request link binding. This is not authentication or authorization. */
final class ReviewLink {
    private static final Pattern ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
    private final String device;
    private final String origin;
    final String executionId;

    private ReviewLink(String device, String origin, String executionId) {
        this.device = device;
        this.origin = origin;
        this.executionId = executionId;
    }

    static ReviewLink parse(String link, String independentlyPairedDevice, String independentlyPairedOrigin) {
        if (!Review.validPair(independentlyPairedDevice, independentlyPairedOrigin)
            || link == null || link.length() > 512) throw new IllegalArgumentException("Invalid pairing or link");
        // No redirects, normalization, encoded delimiters, alternate hosts, parameters,
        // fragments, or fallback. Match the server's exact canonical link shape.
        String prefix = independentlyPairedOrigin + "/owner-approval?execution_id=";
        if (!link.startsWith(prefix)) throw new IllegalArgumentException("Wrong request origin");
        String id = link.substring(prefix.length());
        if (!ID.matcher(id).matches()) throw new IllegalArgumentException("Invalid request identity");
        return new ReviewLink(independentlyPairedDevice, independentlyPairedOrigin, id);
    }

    URI reviewEndpoint() {
        return URI.create(origin + "/api/owner-jobs/proposals/" + executionId);
    }

    URI relayEndpoint() {
        return URI.create(origin + "/api/owner-jobs/relay");
    }

    boolean matches(Review review) {
        if(review==null)return false;
        try {
            var payload=JsonParser.parseString(review.payload).getAsJsonObject();
            return device.equals(payload.get("device_id").getAsString())
                && origin.equals(payload.get("audience").getAsString())
                && executionId.equals(payload.get("execution_id").getAsString());
        } catch(RuntimeException e) {return false;}
    }

    Review prepare(String authenticatedProposal, long now) throws Exception {
        return Review.prepareForRequest(authenticatedProposal, device, origin, executionId, now);
    }
}
