package app.commandcore.ownerapproval;

import org.junit.Test;
import static org.junit.Assert.*;

public class ReviewLinkTest {
    private static final String DEVICE="12345678-1234-4123-8123-123456789abc";
    private static final String ORIGIN="https://fixture.invalid";
    private static final String ID="22345678-1234-4123-8123-123456789abc";
    private static final String OTHER="32345678-1234-4123-8123-123456789abc";
    private static String url(String id) { return ORIGIN+"/owner-approval?execution_id="+id; }
    private static String proposal(String id) {
        return "{\"execution_id\":\""+id+"\",\"device_id\":\""+DEVICE+"\",\"audience\":\""+ORIGIN+
            "\",\"tool\":\"shell.exec\",\"arguments\":{\"command\":\"id -u\",\"timeout_ms\":1000},\"proposal_expires_at\":1300}";
    }
    @Test public void exactLinkAndResponseAreBound() throws Exception {
        ReviewLink link=ReviewLink.parse(url(ID),DEVICE,ORIGIN);
        assertEquals(ID,link.executionId);
        assertEquals(ORIGIN+"/api/owner-jobs/proposals/"+ID,link.reviewEndpoint().toASCIIString());
        assertEquals(ORIGIN+"/api/owner-jobs/relay",link.relayEndpoint().toASCIIString());
        Review review=link.prepare(proposal(ID),1000);
        assertTrue(review.payload.contains(ID));
        assertThrows(IllegalArgumentException.class,()->link.prepare(proposal(OTHER),1000));
    }
    @Test public void malformedOrForeignLinksAreRejected() {
        for(String link : new String[]{
            url(ID)+"&execution_id="+OTHER,url(ID)+"#fragment",url(ID)+"&other=1",
            url(ID).replace("https:","http:"),url(ID).replace("fixture.invalid","fixture.invalid.attacker.invalid"),
            url(ID).replace("fixture.invalid","fixture.invalid@attacker.invalid"),
            url(ID).replace("owner-approval","%6fwner-approval"),url(ID).replace("execution_id","execution%5fid"),
            url(ID).replace(ID,ID.toUpperCase(java.util.Locale.ROOT)),url(ID).replace(ID,"%32"+ID.substring(1)),
            ORIGIN+"/other?execution_id="+ID,ORIGIN+"/owner-approval?execution_id=wrong",
            ORIGIN+"/owner-approval?execution_id="+ID+"/",url(ID)+" "
        }) assertThrows(IllegalArgumentException.class,()->ReviewLink.parse(link,DEVICE,ORIGIN));
        assertThrows(IllegalArgumentException.class,()->ReviewLink.parse(url(ID),DEVICE,"https://other.invalid"));
        assertThrows(IllegalArgumentException.class,()->ReviewLink.parse(url(ID),DEVICE,ORIGIN+"/"));
    }
}
