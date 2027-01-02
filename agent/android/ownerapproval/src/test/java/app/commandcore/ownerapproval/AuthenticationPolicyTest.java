package app.commandcore.ownerapproval;

import android.hardware.biometrics.BiometricManager;
import android.security.keystore.KeyProperties;
import org.junit.Test;
import static org.junit.Assert.*;

public class AuthenticationPolicyTest {
    @Test public void credentialOnlyPairingRequiresNoBiometrics() {
        int key=AuthenticationPolicy.pairingTypes(false,true);
        assertEquals(KeyProperties.AUTH_DEVICE_CREDENTIAL,key);
        assertEquals(BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            AuthenticationPolicy.promptTypes(key));
    }
    @Test public void newPairingCanUseEitherSecureAuthenticator() {
        int key=AuthenticationPolicy.pairingTypes(true,true);
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG|KeyProperties.AUTH_DEVICE_CREDENTIAL,key);
        assertEquals(BiometricManager.Authenticators.BIOMETRIC_STRONG
            |BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            AuthenticationPolicy.promptTypes(key));
    }
    @Test public void legacyPairedBiometricKeyDoesNotGetBroaderPrompt() {
        assertEquals(BiometricManager.Authenticators.BIOMETRIC_STRONG,
            AuthenticationPolicy.promptTypes(KeyProperties.AUTH_BIOMETRIC_STRONG));
    }
    @Test public void noUnsupportedOrTimedAuthentication() {
        assertThrows(IllegalStateException.class,()->AuthenticationPolicy.pairingTypes(false,false));
        assertThrows(IllegalStateException.class,()->AuthenticationPolicy.pairingTypes(true,false));
        assertThrows(IllegalStateException.class,()->AuthenticationPolicy.promptTypes(0));
        assertThrows(IllegalStateException.class,()->AuthenticationPolicy.promptTypes(255));
        assertTrue(AuthenticationPolicy.perUse(-1));
        assertTrue(AuthenticationPolicy.perUse(0));
        assertFalse(AuthenticationPolicy.perUse(1));
        assertFalse(AuthenticationPolicy.perUse(60));
        assertFalse(AuthenticationPolicy.perUse(-2));
    }
}
