package app.commandcore.ownerapproval;

import java.net.URI;
import java.util.function.LongSupplier;

/**
 * One transient review session for a future independently registered native
 * client. No Android intents, browser launch, permissions, or signing here.
 * Network methods belong on a worker thread; state transitions are synchronized.
 * A locally authenticated Vault must create the exact envelope before submission.
 */
final class ApprovalSession implements AutoCloseable {
    enum State { AUTHORIZING, LOADING, REVIEW_READY, AUTHENTICATION_PENDING, SUBMITTING,
                 ACKNOWLEDGED, UNCONFIRMED, CANCELLED }
    private final ApprovalPkce pkce;
    private final ReviewLink link;
    private final ApprovalTransport transport;
    private final LongSupplier monotonic, wall;
    private State state=State.AUTHORIZING;
    private ApprovalTransport.Access access;
    private Review review;

    ApprovalSession(String userSelectedLink,String pairedDevice,String pairedOrigin,
                    ApprovalPkce.Config config,ApprovalTransport transport,
                    LongSupplier monotonic,LongSupplier wall) {
        link=ReviewLink.parse(userSelectedLink,pairedDevice,pairedOrigin);
        if(!pairedOrigin.equals(origin(config.redirect))
            || !pairedOrigin.equals(origin(URI.create(config.target))))
            throw new IllegalArgumentException("OAuth configuration does not match independent pairing");
        this.transport=transport;this.monotonic=monotonic;this.wall=wall;
        pkce=ApprovalPkce.start(config,monotonic.getAsLong());
    }

    private static String origin(URI uri){return uri.getScheme()+"://"+uri.getRawAuthority();}
    synchronized State state(){return state;}
    synchronized URI authorizationUrl(){
        require(State.AUTHORIZING);
        try{return pkce.authorizationUrl(monotonic.getAsLong());}
        catch(RuntimeException e){close();throw e;}
    }

    // Callback must come from the verified system-browser return path.
    // No network calls occur for an invalid or cancelled callback.
    void load(String callback) throws Exception {
        ApprovalPkce.Exchange exchange;
        synchronized(this){
            require(State.AUTHORIZING);
            try{exchange=pkce.acceptCallback(callback,monotonic.getAsLong());}
            catch(RuntimeException e){close();throw e;}
            state=State.LOADING;
        }
        ApprovalTransport.Access local=null;
        try{
            local=transport.exchange(exchange,monotonic.getAsLong());
            synchronized(this){
                require(State.LOADING);
                access=local;
            }
            Review fetched=transport.fetch(link,local,monotonic.getAsLong(),wall.getAsLong());
            synchronized(this){
                require(State.LOADING);
                if(!live(fetched))throw new IllegalStateException("Review expired");
                review=fetched;state=State.REVIEW_READY;
                local=null; // ownership transferred to this session
            }
        }catch(Exception e){
            close();
            throw e;
        }finally{if(local!=null)local.close();}
    }

    synchronized String exactReview(){
        require(State.REVIEW_READY);
        checkReview();
        return review.payload;
    }

    /** Require a deliberate UI action against the entire unchanged display. */
    synchronized Review beginAuthentication(String displayedExactPayload){
        require(State.REVIEW_READY);
        checkReview();
        if(!review.payload.equals(displayedExactPayload)){
            close();throw new IllegalArgumentException("Displayed review changed");
        }
        state=State.AUTHENTICATION_PENDING;
        return review;
    }

    // A caller must use Vault.approve with the independently authenticated
    // per-use crypto object. No boolean "approved" can produce an envelope.
    // The server/local helper are the ultimate signature authorities.
    void submitSigned(Review captured,String envelope) throws Exception {
        ApprovalTransport.Access credential;
        synchronized(this){
            require(State.AUTHENTICATION_PENDING);
            checkReview();
            if(captured!=review){close();throw new IllegalArgumentException("Stale review");}
            credential=access;
            state=State.SUBMITTING;
        }
        try{
            transport.submit(link,captured,envelope,credential,monotonic.getAsLong(),wall.getAsLong());
            synchronized(this){if(state==State.SUBMITTING)state=State.ACKNOWLEDGED;}
        }catch(Exception e){
            synchronized(this){if(state==State.SUBMITTING)state=State.UNCONFIRMED;}
            throw e;
        }finally{
            synchronized(this){clear();}
        }
    }

    private boolean live(Review r){long now=wall.getAsLong();return r!=null && now>=r.issued && now<r.expires;}
    private void checkReview(){if(!live(review)){close();throw new IllegalStateException("Review expired");}}
    private void require(State expected){if(state!=expected)throw new IllegalStateException("Approval session not available");}
    private void clear(){pkce.cancel();if(access!=null)access.close();access=null;review=null;}

    // Before a submit starts, cancellation abandons the request locally, not
    // an owner denial. During submit, the result is potentially ambiguous:
    // do not retry, poll requester status instead.
    @Override public synchronized void close(){
        if(state==State.SUBMITTING)state=State.UNCONFIRMED;
        else if(state!=State.ACKNOWLEDGED && state!=State.UNCONFIRMED)state=State.CANCELLED;
        clear();
    }
}
