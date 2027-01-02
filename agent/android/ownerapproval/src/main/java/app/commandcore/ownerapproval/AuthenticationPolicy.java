package app.commandcore.ownerapproval;

import android.hardware.biometrics.BiometricManager;
import android.security.keystore.KeyProperties;

/** Exact auth-per-use policy for the independent, disposable approval signer. */
final class AuthenticationPolicy {
    private AuthenticationPolicy() {}

    static int pairingTypes(boolean strongReady, boolean credentialReady) {
        if (!credentialReady) throw new IllegalStateException("Secure device credential required");
        return KeyProperties.AUTH_DEVICE_CREDENTIAL
            | (strongReady ? KeyProperties.AUTH_BIOMETRIC_STRONG : 0);
    }

    static int promptTypes(int keyTypes) {
        int result=0;
        if ((keyTypes & KeyProperties.AUTH_BIOMETRIC_STRONG)!=0)
            result|=BiometricManager.Authenticators.BIOMETRIC_STRONG;
        if ((keyTypes & KeyProperties.AUTH_DEVICE_CREDENTIAL)!=0)
            result|=BiometricManager.Authenticators.DEVICE_CREDENTIAL;
        if (result==0 || (keyTypes & ~(KeyProperties.AUTH_BIOMETRIC_STRONG
            | KeyProperties.AUTH_DEVICE_CREDENTIAL))!=0)
            throw new IllegalStateException("Unsupported key authentication policy");
        return result;
    }

    static boolean perUse(int duration) {
        // Android reports -1 for per-use keys; zero is the generation parameter.
        return duration==-1 || duration==0;
    }
}
