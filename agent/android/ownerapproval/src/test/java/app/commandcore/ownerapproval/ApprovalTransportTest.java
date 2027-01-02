package app.commandcore.ownerapproval;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;
import org.junit.Test;
import static org.junit.Assert.*;

public class ApprovalTransportTest {
    static final String ORIGIN="https://fixture.invalid";
    static final String DEVICE="12345678-1234-4123-8123-123456789abc";
    static final String ID="22345678-1234-4123-8123-123456789abc";
    static final String OTHER="32345678-1234-4123-8123-123456789abc";
    static final String TOKEN="https://identity.fixture.invalid/oauth/token";
    static final String CRED="{\"access_token\":\"fixture-credential\",\"token_type\":\"Bearer\",\"expires_in\":600,\"scope\":\"commandcore:owner-approval\"}";
    private static ApprovalPkce.Exchange exchange() throws Exception {
        ApprovalPkce p=ApprovalPkce.start(new ApprovalPkce.Config("https://identity.fixture.invalid/",
            "https://identity.fixture.invalid/authorize",TOKEN,ORIGIN+"/owner-approval/callback",
            "fixture","audience",ORIGIN),1000);
        String state=Arrays.stream(p.authorizationUrl(1000).getRawQuery().split("&"))
            .filter(s->s.startsWith("state=")).findFirst().orElseThrow().substring(6);
        return p.acceptCallback(ORIGIN+"/owner-approval/callback?code=fixture-code&state="+state,1001);
    }
    private static ReviewLink link(String id){
        return ReviewLink.parse(ORIGIN+"/owner-approval?execution_id="+id,DEVICE,ORIGIN);
    }
    private static String proposal(String id){
        return "{\"execution_id\":\""+id+"\",\"device_id\":\""+DEVICE+"\",\"audience\":\""+ORIGIN+
            "\",\"tool\":\"shell.exec\",\"arguments\":{\"command\":\"id -u\",\"timeout_ms\":1000},\"proposal_expires_at\":1300}";
    }
    static final class Fake extends HttpsURLConnection {
        final int response;
        final String body;
        final ByteArrayOutputStream sent=new ByteArrayOutputStream();
        Fake(URI u,int response,String body)throws IOException {super(u.toURL());this.response=response;this.body=body;}
        @Override public void connect(){}
        @Override public void disconnect(){}
        @Override public boolean usingProxy(){return false;}
        @Override public String getCipherSuite(){return "fixture";}
        @Override public Certificate[] getLocalCertificates(){return new Certificate[0];}
        @Override public Certificate[] getServerCertificates(){return new Certificate[0];}
        @Override public int getResponseCode(){return response;}
        @Override public String getContentType(){return "application/json; charset=utf-8";}
        @Override public InputStream getInputStream(){return new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8));}
        @Override public OutputStream getOutputStream(){return sent;}
    }
    static final class Factory implements ApprovalTransport.ConnectionFactory {
        final List<Fake> calls=new ArrayList<>();
        final Queue<String> bodies=new ArrayDeque<>();
        final Queue<Integer> codes=new ArrayDeque<>();
        void add(int code,String body){codes.add(code);bodies.add(body);}
        @Override public HttpsURLConnection open(URI u)throws IOException{
            Fake f=new Fake(u,codes.remove(),bodies.remove());calls.add(f);return f;
        }
    }
    @Test public void exactNetworkPathsNoRedirectAndOneUseSubmission() throws Exception {
        Factory f=new Factory();f.add(200,CRED);f.add(200,proposal(ID));f.add(200,"{}");
        ApprovalTransport t=new ApprovalTransport(f);
        ApprovalPkce.Exchange x=exchange();
        try(ApprovalTransport.Access a=t.exchange(x,1002)){
            assertEquals(TOKEN,f.calls.get(0).getURL().toString());
            assertNull(f.calls.get(0).getRequestProperty("Authorization"));
            assertTrue(f.calls.get(0).sent.toString("UTF-8").contains("code_verifier="));
            ReviewLink link=link(ID);
            ReviewLink foreign=ReviewLink.parse("https://foreign.invalid/owner-approval?execution_id="+ID,DEVICE,"https://foreign.invalid");
            assertThrows(IllegalArgumentException.class,()->t.fetch(foreign,a,1003,1000));
            Review r=t.fetch(link,a,1003,1000);
            assertEquals(ORIGIN+"/api/owner-jobs/proposals/"+ID,f.calls.get(1).getURL().toString());
            assertEquals("Bearer fixture-credential",f.calls.get(1).getRequestProperty("Authorization"));
            String envelope=r.sign(new byte[32],1001);
            assertThrows(IllegalArgumentException.class,()->t.submit(link(OTHER),r,envelope,a,1004,1002));
            t.submit(link,r,envelope,a,1004,1002);
            assertEquals(ORIGIN+"/api/owner-jobs/relay",f.calls.get(2).getURL().toString());
            assertEquals(envelope,f.calls.get(2).sent.toString("UTF-8"));
            assertThrows(IllegalStateException.class,()->t.submit(link,r,envelope,a,1005,1003));
            assertThrows(IllegalStateException.class,()->t.exchange(x,1005));
            assertEquals(3,f.calls.size());
            for(Fake c:f.calls){assertFalse(c.getInstanceFollowRedirects());assertFalse(c.getUseCaches());}
        }
    }
    @Test public void rejectsUnexpectedProposalAndBroadOrMalformedToken() throws Exception {
        for(String body:new String[]{CRED.replace("commandcore:owner-approval","commandcore:full"),
            CRED.replace("commandcore:owner-approval","commandcore:owner-approval commandcore:full"),
            CRED.replace("fixture-credential","bad token"),
            CRED.replace("\"expires_in\":600","\"expires_in\":0"),
            CRED.replace("\"token_type\":","\"access_token\":\"duplicate\",\"token_type\":")}) {
            Factory f=new Factory();f.add(200,body);
            assertThrows(IOException.class,()->new ApprovalTransport(f).exchange(exchange(),1002));
        }
        Factory f=new Factory();f.add(200,CRED);f.add(200,proposal(OTHER));
        ApprovalTransport t=new ApprovalTransport(f);
        try(ApprovalTransport.Access a=t.exchange(exchange(),1002)){
            assertThrows(IllegalArgumentException.class,()->t.fetch(link(ID),a,1003,1000));
        }
    }
    @Test public void redirectAndAmbiguousSubmitNeverRetryAndTokenExpires() throws Exception {
        Factory redirects=new Factory();redirects.add(302,"");
        ApprovalTransport rt=new ApprovalTransport(redirects);
        ApprovalPkce.Exchange x=exchange();
        assertThrows(IOException.class,()->rt.exchange(x,1002));
        assertThrows(IllegalStateException.class,()->rt.exchange(x,1003));
        assertEquals(1,redirects.calls.size());assertFalse(redirects.calls.get(0).getInstanceFollowRedirects());
        Factory f=new Factory();f.add(200,CRED);f.add(200,proposal(ID));f.add(503,"");
        ApprovalTransport t=new ApprovalTransport(f);
        try(ApprovalTransport.Access a=t.exchange(exchange(),1002)){
            Review r=t.fetch(link(ID),a,1003,1000);
            String envelope=r.sign(new byte[32],1001);
            assertThrows(IOException.class,()->t.submit(link(ID),r,envelope,a,1004,1002));
            assertThrows(IllegalStateException.class,()->t.submit(link(ID),r,envelope,a,1005,1003));
            assertThrows(IllegalStateException.class,()->t.fetch(link(ID),a,301002,1003));
            assertEquals(3,f.calls.size());
        }
    }
}
