package app.commandcore.ownerapproval;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.Test;
import static org.junit.Assert.*;

public class ApprovalPkceTest {
    private static final String ISSUER="https://identity.fixture.invalid/";
    private static final String AUTH="https://identity.fixture.invalid/authorize";
    private static final String TOKEN="https://identity.fixture.invalid/oauth/token";
    private static final String REDIRECT="https://fixture.invalid/owner-approval/callback";
    private static final String TARGET="https://fixture.invalid";
    private static ApprovalPkce.Config config() {
        return new ApprovalPkce.Config(ISSUER, AUTH, TOKEN, REDIRECT, "independent-fixture-client", "audience", TARGET);
    }
    private static Map<String,String> parse(String form) throws Exception {
        Map<String,String> result=new LinkedHashMap<>();
        for (String pair:form.split("&")) {
            String[] parts=pair.split("=",2);
            result.put(URLDecoder.decode(parts[0],"UTF-8"),URLDecoder.decode(parts[1],"UTF-8"));
        }
        return result;
    }
    private static String state(ApprovalPkce p) throws Exception {
        return parse(p.authorizationUrl(1000).getRawQuery()).get("state");
    }
    @Test public void correctS256ScopeAndSingleUseExchange() throws Exception {
        ApprovalPkce p=ApprovalPkce.start(config(),1000);
        URI url=p.authorizationUrl(1000);
        assertTrue(url.toString().startsWith(AUTH+"?"));
        Map<String,String> query=parse(url.getRawQuery());
        assertEquals("code",query.get("response_type"));
        assertEquals("S256",query.get("code_challenge_method"));
        assertEquals(ApprovalPkce.SCOPE,query.get("scope"));
        assertEquals(TARGET,query.get("audience"));
        assertFalse(query.containsKey("client_secret"));
        assertNotEquals(query.get("state"),state(ApprovalPkce.start(config(),1000)));
        String callback=REDIRECT+"?code=fixture%2Bcode&state="+query.get("state");
        ApprovalPkce.Exchange x=p.acceptCallback(callback,2000);
        assertEquals(TOKEN,x.endpoint.toASCIIString());
        Map<String,String> body=parse(x.takeForm(2001));
        assertEquals("fixture+code",body.get("code"));
        assertEquals(REDIRECT,body.get("redirect_uri"));
        assertEquals("independent-fixture-client",body.get("client_id"));
        assertFalse(body.containsKey("client_secret"));
        assertEquals("authorization_code",body.get("grant_type"));
        assertEquals(query.get("code_challenge"),Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(body.get("code_verifier").getBytes(StandardCharsets.US_ASCII))));
        assertThrows(IllegalStateException.class,()->x.takeForm(2002));
        assertThrows(IllegalStateException.class,()->p.acceptCallback(callback,2002));
    }
    @Test public void exactRedirectStateIssuerAndFields() throws Exception {
        ApprovalPkce p=ApprovalPkce.start(config(),1000);
        String qs="?code=dummy&state="+state(p);
        for (String callback:new String[] {
            "https://fixture.invalid.attacker.invalid/owner-approval/callback"+qs,
            REDIRECT+"/other"+qs,REDIRECT+qs+"#fragment",
            REDIRECT+qs+"&state=duplicate",REDIRECT+"?code=dummy&state=wrong",
            REDIRECT+qs+"&iss=https%3A%2F%2Fforeign.invalid",
            REDIRECT+"?code=dummy&state=%zz",
        }) assertThrows(IllegalArgumentException.class,()->p.acceptCallback(callback,2000));
        ApprovalPkce.Exchange x=p.acceptCallback(REDIRECT+qs+"&iss=https%3A%2F%2Fidentity.fixture.invalid%2F",2000);
        assertThrows(IllegalStateException.class,()->x.takeForm(62000));
        assertThrows(IllegalStateException.class,()->x.takeForm(2001));
    }
    @Test public void denialExpiryRollbackAndUnknownCallbackNeverYieldExchange() throws Exception {
        ApprovalPkce p=ApprovalPkce.start(config(),1000);
        String s=state(p);
        assertThrows(IllegalArgumentException.class,()->p.acceptCallback(REDIRECT+"?error=access_denied&state="+s,2000));
        assertThrows(IllegalStateException.class,()->p.acceptCallback(REDIRECT+"?code=dummy&state="+s,2001));
        ApprovalPkce expired=ApprovalPkce.start(config(),1000);
        String ep=state(expired);
        assertThrows(IllegalStateException.class,()->expired.acceptCallback(REDIRECT+"?code=dummy&state="+ep,301000));
        ApprovalPkce rollback=ApprovalPkce.start(config(),1000);
        assertThrows(IllegalStateException.class,()->rollback.authorizationUrl(999));
        ApprovalPkce unexpected=ApprovalPkce.start(config(),1000);
        String su=state(unexpected);
        assertThrows(IllegalArgumentException.class,()->unexpected.acceptCallback(REDIRECT+"?code=dummy&state="+su+"&token_endpoint=evil",2000));
        assertThrows(IllegalStateException.class,()->unexpected.authorizationUrl(2001));
    }
    @Test public void independentConfigurationMustPinCleanHttpsEndpoints() {
        for(String token:new String[]{"http://identity.fixture.invalid/oauth/token","https://identity.fixture.invalid.attacker.invalid/oauth/token",
            "https://identity.fixture.invalid@other.invalid/oauth/token",TOKEN+"?redirect=other",
            "https://identity.fixture.invalid/x/../oauth/token",AUTH})
            assertThrows(IllegalArgumentException.class,()->new ApprovalPkce.Config(ISSUER,AUTH,token,REDIRECT,"fixture","audience",TARGET));
        assertThrows(IllegalArgumentException.class,()->new ApprovalPkce.Config(ISSUER,AUTH,TOKEN,REDIRECT+"?x=1","fixture","audience",TARGET));
        assertThrows(IllegalArgumentException.class,()->new ApprovalPkce.Config(ISSUER,AUTH,TOKEN,REDIRECT,"fixture","arbitrary",TARGET));
    }
}
