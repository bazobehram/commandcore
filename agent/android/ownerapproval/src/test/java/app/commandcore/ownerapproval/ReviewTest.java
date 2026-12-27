package app.commandcore.ownerapproval;

import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.junit.Test;
import static org.junit.Assert.*;

public class ReviewTest {
    private static final String DEVICE="12345678-1234-4123-8123-123456789abc";
    private static final String AUD="https://fixture.invalid";
    private static final String ID="22345678-1234-4123-8123-123456789abc";
    private String proposal(String args) {
        return "{\"execution_id\":\""+ID+"\",\"device_id\":\""+DEVICE+"\",\"audience\":\""+AUD+
            "\",\"tool\":\"shell.exec\",\"arguments\":"+args+",\"proposal_expires_at\":1300}";
    }
    private static final String ARGS="{\"command\":\"id -u\",\"timeout_ms\":1000}";
    @Test public void signatureBindsExactReviewedBytesAndCannotRepeat() throws Exception {
        Review r=Review.prepare(proposal(ARGS),DEVICE,AUD,1000);
        byte[] seed=new byte[32];
        String envelope=r.sign(seed,1001);
        var json=JsonParser.parseString(envelope).getAsJsonObject();
        byte[] payload=Base64.getDecoder().decode(json.get("payload_b64").getAsString());
        assertEquals(r.payload,new String(payload,StandardCharsets.US_ASCII));
        assertEquals(1060,r.expires);
        byte[] domain="commandcore-owner-job-v1\0".getBytes(StandardCharsets.US_ASCII);
        Ed25519Signer verifier=new Ed25519Signer();
        verifier.init(false,new Ed25519PrivateKeyParameters(seed,0).generatePublicKey());
        verifier.update(domain,0,domain.length);verifier.update(payload,0,payload.length);
        assertTrue(verifier.verifySignature(Base64.getDecoder().decode(json.get("signature_b64").getAsString())));
        assertThrows(IllegalStateException.class,()->r.sign(seed,1002));
    }
    @Test public void rejectWrongPairExpiredDuplicateAndUnbounded() throws Exception {
        assertThrows(Exception.class,()->Review.prepare(proposal(ARGS),DEVICE,"https://other.invalid",1000));
        assertThrows(Exception.class,()->Review.prepare(proposal(ARGS),DEVICE,AUD,1300));
        assertThrows(Exception.class,()->Review.prepare(proposal(ARGS).replace("\"device_id\":","\"device_id\":\"bad\",\"device_id\":"),DEVICE,AUD,1000));
        for(String args:new String[]{"{\"command\":\"id\",\"timeout_ms\":10001}","{\"command\":\"id\",\"timeout_ms\":1e3}","{\"command\":\"id\",\"timeout_ms\":1000,\"cwd\":\"relative\"}","{\"command\":\"id\",\"timeout_ms\":1000,\"env\":{}}"}) {
            assertThrows(Exception.class,()->Review.prepare(proposal(args),DEVICE,AUD,1000));
        }
        assertThrows(IllegalStateException.class,()->Review.prepare(proposal(ARGS),DEVICE,AUD,1000).sign(new byte[32],1060));
    }
    @Test public void controlAndUnicodeEscapesVisible() throws Exception {
        Review r=Review.prepare(proposal("{\"command\":\"id \\u202e\\n\",\"timeout_ms\":1000}"),DEVICE,AUD,1000);
        assertTrue(r.payload.contains("\\u202e"));
        assertTrue(r.payload.contains("\\u000a"));
        assertFalse(r.payload.contains(String.valueOf((char)0x202e)));
        assertThrows(Exception.class,()->Review.prepare(proposal("{\"command\":\"\\ud800\",\"timeout_ms\":1000}"),DEVICE,AUD,1000));
    }
}
