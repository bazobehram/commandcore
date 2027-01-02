package app.commandcore.ownerapproval;

import java.io.IOException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.Test;
import static org.junit.Assert.*;
import static app.commandcore.ownerapproval.ApprovalTransportTest.*;

public class ApprovalSessionTest {
    private static final String LINK=ORIGIN+"/owner-approval?execution_id="+ID;
    private static final String PROPOSAL="{\"execution_id\":\""+ID+"\",\"device_id\":\""+DEVICE+
        "\",\"audience\":\""+ORIGIN+"\",\"tool\":\"shell.exec\",\"arguments\":{\"command\":\"id -u\",\"timeout_ms\":1000},\"proposal_expires_at\":1300}";
    private final AtomicLong mono=new AtomicLong(1000),wall=new AtomicLong(1000);
    private ApprovalPkce.Config config(String target){
        return new ApprovalPkce.Config("https://identity.fixture.invalid/","https://identity.fixture.invalid/authorize",
            TOKEN,ORIGIN+"/owner-approval/callback","fixture","audience",target);
    }
    private ApprovalSession start(Factory f){
        return new ApprovalSession(LINK,DEVICE,ORIGIN,config(ORIGIN),new ApprovalTransport(f),mono::get,wall::get);
    }
    private String callback(ApprovalSession s){
        String state=Arrays.stream(s.authorizationUrl().getRawQuery().split("&"))
            .filter(v->v.startsWith("state=")).findFirst().orElseThrow().substring(6);
        return ORIGIN+"/owner-approval/callback?code=fixture-code&state="+state;
    }

    @Test public void explicitReviewThenOneSignedSubmission() throws Exception {
        Factory f=new Factory();f.add(200,CRED);f.add(200,PROPOSAL);f.add(200,"{}");
        try(ApprovalSession s=start(f)){
            assertThrows(IllegalStateException.class,()->s.beginAuthentication(""));
            s.load(callback(s));
            assertEquals(ApprovalSession.State.REVIEW_READY,s.state());
            String displayed=s.exactReview();
            assertTrue(displayed.contains("id -u"));
            Review r=s.beginAuthentication(displayed);
            assertEquals(ApprovalSession.State.AUTHENTICATION_PENDING,s.state());
            assertThrows(IllegalStateException.class,()->s.beginAuthentication(displayed));
            String envelope=r.sign(new byte[32],1001); // test fixture, not biometric proof
            wall.incrementAndGet();
            s.submitSigned(r,envelope);
            assertEquals(ApprovalSession.State.ACKNOWLEDGED,s.state());
            assertThrows(IllegalStateException.class,()->s.submitSigned(r,envelope));
            assertEquals(3,f.calls.size());
        }
    }

    @Test public void rejectForeignConfigCallbackAndChangedDisplay() throws Exception {
        Factory f=new Factory();
        assertThrows(IllegalArgumentException.class,()->new ApprovalSession(LINK,DEVICE,ORIGIN,
            config("https://other.invalid"),new ApprovalTransport(f),mono::get,wall::get));
        try(ApprovalSession s=start(f)){
            assertThrows(IllegalArgumentException.class,()->s.load(ORIGIN+"/owner-approval/callback?state=bad&code=bad"));
            assertEquals(ApprovalSession.State.CANCELLED,s.state());
            assertEquals(0,f.calls.size());
        }
        f.add(200,CRED);f.add(200,PROPOSAL);
        try(ApprovalSession s=start(f)){
            s.load(callback(s));
            assertThrows(IllegalArgumentException.class,()->s.beginAuthentication("different"));
            assertEquals(ApprovalSession.State.CANCELLED,s.state());
            assertEquals(2,f.calls.size());
        }
    }

    @Test public void cancelledExpiredAndAmbiguousSessionsNeverSubmitAgain() throws Exception {
        Factory f=new Factory();f.add(200,CRED);f.add(200,PROPOSAL);
        try(ApprovalSession s=start(f)){
            s.load(callback(s));Review r=s.beginAuthentication(s.exactReview());s.close();
            assertThrows(IllegalStateException.class,()->s.submitSigned(r,""));
            assertEquals(2,f.calls.size());
        }
        f.add(200,CRED);f.add(200,PROPOSAL);
        try(ApprovalSession s=start(f)){
            s.load(callback(s));wall.set(1060);
            assertThrows(IllegalStateException.class,s::exactReview);
            assertEquals(ApprovalSession.State.CANCELLED,s.state());
            assertEquals(4,f.calls.size());
        }
        wall.set(1000);f.add(200,CRED);f.add(200,PROPOSAL);f.add(503,"");
        try(ApprovalSession s=start(f)){
            s.load(callback(s));Review r=s.beginAuthentication(s.exactReview());
            String signed=r.sign(new byte[32],1001);wall.set(1001);
            assertThrows(IOException.class,()->s.submitSigned(r,signed));
            assertEquals(ApprovalSession.State.UNCONFIRMED,s.state());
            assertThrows(IllegalStateException.class,()->s.submitSigned(r,signed));
            assertEquals(7,f.calls.size());
        }
    }
}
