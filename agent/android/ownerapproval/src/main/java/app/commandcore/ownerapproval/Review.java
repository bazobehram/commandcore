package app.commandcore.ownerapproval;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.net.URI;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Offline, exact-byte approval for the disposable bounded shell pilot only. */
final class Review {
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
    private static final byte[] DOMAIN = "commandcore-owner-job-v1\0".getBytes(StandardCharsets.US_ASCII);
    final String payload;
    final long issued;
    final long expires;
    private boolean used;
    private boolean submissionClaimed;

    private Review(String payload, long issued, long expires) {
        this.payload = payload;
        this.issued = issued;
        this.expires = expires;
    }

    static boolean validPair(String device, String audience) {
        try {
            URI u = URI.create(audience);
            return UUID.matcher(device).matches() && audience.length() <= 256
                && audience.equals("https://" + u.getRawAuthority())
                && u.getHost() != null && u.getRawUserInfo() == null
                && u.getRawQuery() == null && u.getRawFragment() == null;
        } catch (RuntimeException e) { return false; }
    }

    private static String validated(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (++i >= s.length() || !Character.isLowSurrogate(s.charAt(i))) throw new IllegalArgumentException("Invalid Unicode");
            } else if (Character.isLowSurrogate(c)) throw new IllegalArgumentException("Invalid Unicode");
        }
        return s;
    }

    private static Map<String,Object> readObject(JsonReader r, int depth) throws Exception {
        if (depth > 2) throw new IllegalArgumentException("Unexpected nesting");
        Map<String,Object> out = new LinkedHashMap<>();
        r.beginObject();
        while (r.hasNext()) {
            String name = validated(r.nextName());
            if (out.containsKey(name) || out.size() >= 10) throw new IllegalArgumentException("Duplicate or excessive fields");
            JsonToken t = r.peek();
            Object value;
            if (t == JsonToken.STRING) value = validated(r.nextString());
            else if (t == JsonToken.BEGIN_OBJECT) value = readObject(r, depth+1);
            else if (t == JsonToken.NUMBER) {
                String n = r.nextString();
                if (!n.matches("0|[1-9][0-9]{0,15}")) throw new IllegalArgumentException("Invalid integer");
                long v = Long.parseLong(n);
                if (v > 9007199254740991L) throw new IllegalArgumentException("Unsafe integer");
                value = v;
            } else throw new IllegalArgumentException("Unexpected value");
            out.put(name, value);
        }
        r.endObject();
        return out;
    }

    static Review prepare(String raw, String pairedDevice, String pairedAudience, long now) throws Exception {
        return prepareForRequest(raw, pairedDevice, pairedAudience, null, now);
    }

    static Review prepareForRequest(String raw, String pairedDevice, String pairedAudience,
                                    String expectedExecutionId, long now) throws Exception {
        if (!validPair(pairedDevice, pairedAudience) || now <= 0
            || validated(raw).getBytes(StandardCharsets.UTF_8).length > 32768) throw new IllegalArgumentException("Invalid pairing or request size");
        Map<String,Object> p;
        try (JsonReader r = new JsonReader(new StringReader(raw))) {
            r.setStrictness(Strictness.STRICT);
            p = readObject(r,0);
            if (r.peek() != JsonToken.END_DOCUMENT) throw new IllegalArgumentException("Trailing input");
        }
        if (!p.keySet().equals(Set.of("execution_id","device_id","audience","tool","arguments","proposal_expires_at"))
            || !(p.get("execution_id") instanceof String)
            || !UUID.matcher((String)p.get("execution_id")).matches()
            || (expectedExecutionId != null && !expectedExecutionId.equals(p.get("execution_id")))
            || !pairedDevice.equals(p.get("device_id")) || !pairedAudience.equals(p.get("audience"))
            || !"shell.exec".equals(p.get("tool")) || !(p.get("proposal_expires_at") instanceof Long)
            || !(p.get("arguments") instanceof Map)) throw new IllegalArgumentException("Recipient or request mismatch");
        long deadline = (Long)p.get("proposal_expires_at");
        if (deadline <= now || deadline > now + 300) throw new IllegalArgumentException("Expired request");
        @SuppressWarnings("unchecked") Map<String,Object> a = (Map<String,Object>)p.get("arguments");
        if (!(a.keySet().equals(Set.of("command","timeout_ms")) || a.keySet().equals(Set.of("command","timeout_ms","cwd")))
            || !(a.get("command") instanceof String) || !(a.get("timeout_ms") instanceof Long))
            throw new IllegalArgumentException("Unsupported operation");
        String command = (String)a.get("command");
        long timeout = (Long)a.get("timeout_ms");
        if (command.trim().isEmpty() || command.indexOf(0)>=0 || command.getBytes(StandardCharsets.UTF_8).length>8192
            || timeout<100 || timeout>10000) throw new IllegalArgumentException("Invalid command or timeout");
        String cwd=null;
        if (a.containsKey("cwd")) {
            if (!(a.get("cwd") instanceof String)) throw new IllegalArgumentException("Invalid directory");
            cwd=(String)a.get("cwd");
            if (!cwd.startsWith("/") || cwd.indexOf(0)>=0 || cwd.getBytes(StandardCharsets.UTF_8).length>4096)
                throw new IllegalArgumentException("Invalid directory");
        }
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        StringBuilder hex=new StringBuilder();
        for(byte b:nonce) hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
        long expires=Math.min(now+60,deadline);
        String text="{\n  \"version\": 1,\n  \"device_id\": "+quote(pairedDevice)
            +",\n  \"audience\": "+quote(pairedAudience)+",\n  \"execution_id\": "+quote((String)p.get("execution_id"))
            +",\n  \"nonce\": "+quote(hex.toString())+",\n  \"issued_at\": "+now+",\n  \"expires_at\": "+expires
            +",\n  \"profile\": \"FULL_CONTROL\",\n  \"tool\": \"shell.exec\",\n  \"arguments\": {\n    \"command\": "+quote(command)
            +",\n    \"timeout_ms\": "+timeout+(cwd==null?"":",\n    \"cwd\": "+quote(cwd))+"\n  }\n}";
        return new Review(text,now,expires);
    }

    // Display ASCII escapes for all non-ASCII/control characters: no invisible
    // bidi or terminal-control characters can disguise the reviewed command.
    static String quote(String s) {
        StringBuilder out=new StringBuilder("\"");
        for(char c:validated(s).toCharArray()) {
            if(c=='"' || c=='\\') out.append('\\').append(c);
            else if(c<32 || c>126) out.append(String.format(java.util.Locale.ROOT,"\\u%04x",(int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    synchronized void claimSubmission(long now) {
        if(!used || submissionClaimed || now<issued || now>=expires)
            throw new IllegalStateException("Review not signed, expired or submission already attempted");
        submissionClaimed=true;
    }

    synchronized String sign(byte[] seed, long now) {
        if(used || now<issued || now>=expires || seed.length!=32) throw new IllegalStateException("Review expired or already used");
        used=true;
        byte[] bytes=payload.getBytes(StandardCharsets.US_ASCII);
        Ed25519Signer signer=new Ed25519Signer();
        signer.init(true,new Ed25519PrivateKeyParameters(seed,0));
        signer.update(DOMAIN,0,DOMAIN.length);
        signer.update(bytes,0,bytes.length);
        return "{\"payload_b64\":"+quote(Base64.getEncoder().encodeToString(bytes))
            +",\"signature_b64\":"+quote(Base64.getEncoder().encodeToString(signer.generateSignature()))+"}";
    }
}
