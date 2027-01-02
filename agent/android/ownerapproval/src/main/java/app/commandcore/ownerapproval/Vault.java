package app.commandcore.ownerapproval;
import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;

/** Hardware-enforced authentication per use; no private-key export. */
final class Vault {
    private static final String ALIAS="commandcore.ownerapproval.wrap.v1";
    private final SharedPreferences prefs;
    private final KeyStore store;

    Vault(Context context) throws Exception {
        prefs=context.getSharedPreferences("ownerapproval-v1", Context.MODE_PRIVATE);
        store=KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
    }
    boolean paired() { return prefs.contains("sealed"); }
    String device() { return prefs.getString("device",""); }
    String audience() { return prefs.getString("audience",""); }
    String publicKey() { return prefs.getString("public",""); }

    private static byte[] aad(String device,String audience) {
        if(!Review.validPair(device,audience)) throw new IllegalArgumentException("Invalid pairing");
        return ("commandcore-ownerapproval-v1\0"+device+"\0"+audience).getBytes(StandardCharsets.UTF_8);
    }
    private static int requireHardware(SecretKey key) throws Exception {
        if(key==null) throw new IllegalStateException("Key unavailable");
        KeyInfo info=(KeyInfo)SecretKeyFactory.getInstance(key.getAlgorithm(),"AndroidKeyStore")
            .getKeySpec(key,KeyInfo.class);
        if(!info.isInsideSecureHardware() || !info.isUserAuthenticationRequirementEnforcedBySecureHardware() || !info.isUserAuthenticationRequired()
            || !AuthenticationPolicy.perUse(info.getUserAuthenticationValidityDurationSeconds()))
            throw new IllegalStateException("Hardware-backed per-use authentication unavailable");
        int keyTypes=info.getUserAuthenticationType();
        AuthenticationPolicy.promptTypes(keyTypes);
        return keyTypes;
    }
    int promptAuthenticators() throws Exception {
        return AuthenticationPolicy.promptTypes(requireHardware((SecretKey)store.getKey(ALIAS,null)));
    }

    Cipher beginPair(String device,String audience,int keyTypes) throws Exception {
        if(paired()) throw new IllegalStateException("Already paired");
        aad(device,audience);
        AuthenticationPolicy.promptTypes(keyTypes);
        if((keyTypes & KeyProperties.AUTH_DEVICE_CREDENTIAL)==0)
            throw new IllegalStateException("Device credential required for new pairing");
        // A canceled first-run setup may leave an unused alias. Never remove
        // a paired key automatically, including after biometric invalidation.
        if(store.containsAlias(ALIAS)) store.deleteEntry(ALIAS);
        KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0,keyTypes).build());
        SecretKey key=g.generateKey();
        if(requireHardware(key)!=keyTypes) throw new IllegalStateException("Key authentication policy mismatch");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key);
        return cipher;
    }

    void finishPair(Cipher authenticated,String device,String audience) throws Exception {
        if(paired()) throw new IllegalStateException("Already paired");
        byte[] seed=new byte[32];
        new SecureRandom().nextBytes(seed);
        try {
            authenticated.updateAAD(aad(device,audience));
            byte[] sealed=authenticated.doFinal(seed);
            String publicKey=Base64.getEncoder().encodeToString(
                new Ed25519PrivateKeyParameters(seed,0).generatePublicKey().getEncoded());
            if(!prefs.edit().putString("device",device).putString("audience",audience)
                .putString("public",publicKey).putString("iv",Base64.getEncoder().encodeToString(authenticated.getIV()))
                .putString("sealed",Base64.getEncoder().encodeToString(sealed)).commit())
                throw new IllegalStateException("Pairing storage failed");
        } finally { Arrays.fill(seed,(byte)0); }
    }
    Cipher beginApproval() throws Exception {
        if(!paired()) throw new IllegalStateException("Pair first");
        SecretKey key=(SecretKey)store.getKey(ALIAS,null);
        requireHardware(key);
        byte[] iv=Base64.getDecoder().decode(prefs.getString("iv",""));
        if(iv.length!=12) throw new IllegalStateException("Invalid wrapped key");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,iv));
        return cipher;
    }
    String approve(Cipher authenticated,Review review,long now) throws Exception {
        if(!paired() || now>=review.expires || now<review.issued) throw new IllegalStateException("Review expired");
        authenticated.updateAAD(aad(device(),audience()));
        byte[] sealed=Base64.getDecoder().decode(prefs.getString("sealed",""));
        if(sealed.length!=48) throw new IllegalStateException("Invalid wrapped key");
        byte[] seed=authenticated.doFinal(sealed);
        try { return review.sign(seed,now); }
        finally { Arrays.fill(seed,(byte)0); }
    }
}
