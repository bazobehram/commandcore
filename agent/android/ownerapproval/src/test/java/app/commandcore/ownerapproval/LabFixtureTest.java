package app.commandcore.ownerapproval;

import org.junit.Test;
import static org.junit.Assert.*;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import java.util.Base64;

public class LabFixtureTest {
    @Test public void fixedLabIdentityAndExactSignature() throws Exception {
        long now=1700000000L;
        Review first=LabFixture.fresh(now), second=LabFixture.fresh(now);
        assertTrue(first.payload.contains(LabFixture.DEVICE));
        assertTrue(first.payload.contains(LabFixture.ORIGIN));
        assertTrue(first.payload.contains(LabFixture.COMMAND));
        assertNotEquals(first.payload,second.payload);
        byte[] seed=new byte[32];
        String pub=Base64.getEncoder().encodeToString(
            new Ed25519PrivateKeyParameters(seed,0).generatePublicKey().getEncoded());
        String signed=first.sign(seed,now);
        assertTrue(LabFixture.verify(first,signed,pub));
        assertFalse(LabFixture.verify(second,signed,pub));
        assertFalse(LabFixture.verify(first,signed,"invalid"));
        assertThrows(IllegalStateException.class,()->first.sign(seed,now));
    }
}
