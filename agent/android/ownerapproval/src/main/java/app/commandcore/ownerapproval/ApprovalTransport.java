package app.commandcore.ownerapproval;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import javax.net.ssl.HttpsURLConnection;

/** Narrow native transport candidate. No Android UI, network permission or OAuth registration. */
final class ApprovalTransport {
    private static final int MAX_REPLY=32768;
    private static final int TIMEOUT=8000;
    interface ConnectionFactory { HttpsURLConnection open(URI uri) throws IOException; }
    private final ConnectionFactory connections;
    ApprovalTransport() { this(uri -> (HttpsURLConnection)uri.toURL().openConnection()); }
    ApprovalTransport(ConnectionFactory connections) { this.connections=connections; }

    static final class Access implements AutoCloseable {
        private String bearer;
        private final long started, lifetime;
        private final String origin;
        private Access(String bearer,long started,long lifetime,String origin) {
            this.bearer=bearer; this.started=started; this.lifetime=lifetime;this.origin=origin;
        }
        private synchronized String value(URI endpoint,long now) {
            if(!origin.equals(endpoint.getScheme()+"://"+endpoint.getRawAuthority()))
                throw new IllegalArgumentException("Approval credential destination mismatch");
            if(bearer==null || now<started || now-started>=lifetime) {
                close(); throw new IllegalStateException("Approval credential expired");
            }
            return bearer;
        }
        @Override public synchronized void close(){bearer=null;}
    }

    Access exchange(ApprovalPkce.Exchange exchange,long monotonicMs) throws IOException {
        String form=exchange.takeForm(monotonicMs); // consume before network
        String reply=request(exchange.endpoint,"POST","application/x-www-form-urlencoded",form,null,true);
        return parseToken(reply,monotonicMs,exchange.resourceOrigin);
    }

    Review fetch(ReviewLink link,Access token,long monotonicMs,long wallSeconds) throws Exception {
        String proposal=request(link.reviewEndpoint(),"GET",null,null,token.value(link.reviewEndpoint(),monotonicMs),true);
        return link.prepare(proposal,wallSeconds);
    }

    void deny(ReviewLink link,Access token,long monotonicMs) throws IOException {
        request(link.reviewEndpoint(),"DELETE",null,null,token.value(link.reviewEndpoint(),monotonicMs),false);
    }

    // An HTTP 200 is only acknowledgement of the relay response, not a claim
    // by this client that an administrator operation succeeded. An uncertain
    // network result must be checked through request status, not retried.
    void submit(ReviewLink link,Review reviewed,String signedEnvelope,Access token,
                long monotonicMs,long wallSeconds) throws IOException {
        String bearer=token.value(link.relayEndpoint(),monotonicMs);
        if(!link.matches(reviewed) || !matchesEnvelope(reviewed,signedEnvelope))
            throw new IllegalArgumentException("Signed review identity mismatch");
        reviewed.claimSubmission(wallSeconds); // exactly one attempt, even on failure
        request(link.relayEndpoint(),"POST","application/json",signedEnvelope,bearer,false);
    }

    private String request(URI uri,String method,String type,String body,String bearer,boolean readBody) throws IOException {
        HttpsURLConnection c=null;
        try {
            if(!"https".equals(uri.getScheme()))throw new IOException("HTTPS required");
            c=connections.open(uri);
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(TIMEOUT);c.setReadTimeout(TIMEOUT);
            c.setUseCaches(false);
            c.setRequestMethod(method);
            c.setRequestProperty("Accept","application/json");
            c.setRequestProperty("Cache-Control","no-store");
            if(bearer!=null)c.setRequestProperty("Authorization","Bearer "+bearer);
            if(body!=null){
                byte[] bytes=body.getBytes(StandardCharsets.UTF_8);
                if(bytes.length>65536)throw new IOException("Request too large");
                c.setRequestProperty("Content-Type",type);
                c.setDoOutput(true);
                // Streaming mode disables automatic redirect/auth resubmission.
                c.setFixedLengthStreamingMode(bytes.length);
                try(var output=c.getOutputStream()){output.write(bytes);}
            }
            if(c.getResponseCode()!=200)throw new IOException("Approval endpoint did not acknowledge");
            if(!readBody)return "";
            String contentType=c.getContentType();
            if(contentType==null || !contentType.split(";",2)[0].trim().equalsIgnoreCase("application/json"))
                throw new IOException("Invalid approval response type");
            try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buffer=new byte[4096];int n;
                while((n=in.read(buffer))!=-1){
                    if(out.size()+n>MAX_REPLY)throw new IOException("Response too large");
                    out.write(buffer,0,n);
                }
                return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(out.toByteArray())).toString();
            }
        } catch(IOException | RuntimeException e) {
            // No token, code, payload, remote response, redirect or URL in errors.
            throw new IOException("Approval request unavailable or unconfirmed; do not retry a submission");
        } finally {if(c!=null)c.disconnect();}
    }

    private static Access parseToken(String raw,long started,String origin) throws IOException {
        String bearer=null,type=null,scope=null;
        long expiry=-1;
        Set<String> seen=new HashSet<>();
        try(JsonReader r=new JsonReader(new StringReader(raw))){
            r.setStrictness(Strictness.STRICT);
            r.beginObject();
            while(r.hasNext()){
                String name=r.nextName();
                if(!seen.add(name)||seen.size()>32)throw new IllegalArgumentException();
                switch(name){
                    case "access_token": if(r.peek()!=JsonToken.STRING)throw new IllegalArgumentException();bearer=r.nextString();break;
                    case "token_type": if(r.peek()!=JsonToken.STRING)throw new IllegalArgumentException();type=r.nextString();break;
                    case "scope": if(r.peek()!=JsonToken.STRING)throw new IllegalArgumentException();scope=r.nextString();break;
                    case "expires_in": if(r.peek()!=JsonToken.NUMBER)throw new IllegalArgumentException();
                        String n=r.nextString();if(!n.matches("[1-9][0-9]{0,9}"))throw new IllegalArgumentException();
                        expiry=Long.parseLong(n);break;
                    default: r.skipValue();
                }
            }
            r.endObject();
            if(r.peek()!=JsonToken.END_DOCUMENT || !"Bearer".equalsIgnoreCase(type)
                || bearer==null || bearer.length()>8192 || !bearer.matches("[A-Za-z0-9._~+/-]+=*")
                || expiry<=0 || started<0)throw new IllegalArgumentException();
            if(scope!=null){
                Set<String> cc=new HashSet<>();
                for(String s:scope.split(" "))if(s.startsWith("commandcore:"))cc.add(s);
                if(!cc.equals(Set.of(ApprovalPkce.SCOPE)))throw new IllegalArgumentException();
            }
            return new Access(bearer,started,Math.min(expiry,300)*1000,origin);
        }catch(Exception e){throw new IOException("Invalid approval credential response");}
    }

    private static boolean matchesEnvelope(Review review,String raw) {
        if(raw==null || raw.length()>65536)return false;
        String payload=null,signature=null;
        Set<String> seen=new HashSet<>();
        try(JsonReader r=new JsonReader(new StringReader(raw))){
            r.setStrictness(Strictness.STRICT);r.beginObject();
            while(r.hasNext()){
                String field=r.nextName();
                if(!seen.add(field)||r.peek()!=JsonToken.STRING)return false;
                if("payload_b64".equals(field))payload=r.nextString();
                else if("signature_b64".equals(field))signature=r.nextString();
                else return false;
            }
            r.endObject();
            return r.peek()==JsonToken.END_DOCUMENT && payload!=null && signature!=null
                && Base64.getDecoder().decode(signature).length==64
                && MessageDigest.isEqual(review.payload.getBytes(StandardCharsets.US_ASCII),
                    Base64.getDecoder().decode(payload));
        }catch(Exception e){return false;}
    }
}
