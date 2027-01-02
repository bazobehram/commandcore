package app.commandcore.ownerapproval;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** No real device, network, command execution or export in the isolated lab. */
final class LabFixture {
    static final String DEVICE = "11111111-1111-4111-8111-111111111111";
    static final String ORIGIN = "https://owner-approval-lab.invalid";
    static final String COMMAND = "printf '%s' 'CommandCore approval lab'";
    private static final byte[] DOMAIN = "commandcore-owner-job-v1\0".getBytes(StandardCharsets.US_ASCII);
    static Review fresh(long now) throws Exception {
        JsonObject proposal = new JsonObject();
        proposal.addProperty("execution_id", UUID.randomUUID().toString());
        proposal.addProperty("device_id", DEVICE);
        proposal.addProperty("audience", ORIGIN);
        proposal.addProperty("tool", "shell.exec");
        proposal.addProperty("proposal_expires_at", now + 120);
        JsonObject args = new JsonObject();
        args.addProperty("command", COMMAND);
        args.addProperty("timeout_ms", 1000);
        proposal.add("arguments", args);
        return Review.prepare(proposal.toString(), DEVICE, ORIGIN, now);
    }
    static boolean verify(Review review, String envelope, String publicKey) {
        try {
            JsonObject e = JsonParser.parseString(envelope).getAsJsonObject();
            if(e.size()!=2) return false;
            byte[] payload=Base64.getDecoder().decode(e.get("payload_b64").getAsString());
            byte[] sig=Base64.getDecoder().decode(e.get("signature_b64").getAsString());
            byte[] key=Base64.getDecoder().decode(publicKey);
            if(key.length!=32 || sig.length!=64 || !MessageDigest.isEqual(
                payload, review.payload.getBytes(StandardCharsets.US_ASCII))) return false;
            Ed25519Signer verifier=new Ed25519Signer();
            verifier.init(false, new Ed25519PublicKeyParameters(key,0));
            verifier.update(DOMAIN,0,DOMAIN.length);
            verifier.update(payload,0,payload.length);
            return verifier.verifySignature(sig);
        } catch(Exception e) { return false; }
    }
}
