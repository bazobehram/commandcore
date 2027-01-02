package app.commandcore.ownerapproval;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.graphics.Color;
import android.graphics.Typeface;
import android.view.WindowManager;
import android.widget.*;
import android.text.InputType;
import android.text.InputFilter;
import javax.crypto.Cipher;

/** Human-operated, standalone offline signer. Never accepts external request intents. */
public final class ApprovalActivity extends Activity {
    private LinearLayout column;
    private TextView status, exact, output;
    private EditText input;
    private Button approve, reviewButton;
    private Vault vault;
    private Review pending;
    private CancellationSignal biometric;
    private Runnable cancelReset;
    private boolean active;
    private static final int TEAL=Color.rgb(11,128,119);
    private static final int INK=Color.rgb(34,49,72);

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(TEAL);
        ScrollView scroll=new ScrollView(this);
        column=new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(dp(22),dp(22),dp(22),dp(30));
        scroll.setFillViewport(true);
        scroll.addView(column);
        setContentView(scroll);
        ImageView mark=new ImageView(this);
        mark.setImageResource(R.drawable.commandcore_mark);
        column.addView(mark,new LinearLayout.LayoutParams(dp(52),dp(52)));
        text("CommandCore",22,true);
        text(BuildConfig.OWNER_APPROVAL_LAB ? "OWNER APPROVAL • HARDWARE LAB" : "OWNER APPROVAL • DISPOSABLE PILOT",12,true);
        text(BuildConfig.OWNER_APPROVAL_LAB ? "Offline hardware test only. No real device, server, or operation. This test key cannot be used for production." : "Independent offline signer. Never use a debug build or this pilot with a production device or real production key.",14,false);
        status=text("",14,false);
        try {
            vault=new Vault(this);
            if(vault.paired()) {
                if(BuildConfig.OWNER_APPROVAL_LAB && (!LabFixture.DEVICE.equals(vault.device()) || !LabFixture.ORIGIN.equals(vault.audience())))
                    throw new IllegalStateException("Invalid lab pairing");
                requestPage();
            } else pairingPage();
        } catch(Exception e) { status.setText("Secure key storage unavailable. No approval can be made."); }
    }

    private int dp(int v) { return Math.round(v*getResources().getDisplayMetrics().density); }
    private TextView text(String value,int size,boolean bold) {
        TextView t=new TextView(this);
        t.setText(value); t.setTextColor(INK); t.setTextSize(size);
        if(bold)t.setTypeface(null,Typeface.BOLD);
        t.setPadding(0,dp(8),0,dp(8));
        column.addView(t,new LinearLayout.LayoutParams(-1,-2));
        return t;
    }
    private EditText field(String hint,int length,boolean multiline) {
        EditText e=new EditText(this);
        e.setHint(hint);e.setSaveEnabled(false);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | (multiline?InputType.TYPE_TEXT_FLAG_MULTI_LINE:0));
        e.setFilters(new InputFilter[]{new InputFilter.LengthFilter(length)});
        if(multiline)e.setMinLines(4);
        column.addView(e,new LinearLayout.LayoutParams(-1,-2));
        return e;
    }
    private Button button(String title,Runnable action) {
        Button b=new Button(this);
        b.setText(title); b.setAllCaps(false);
        b.setOnClickListener(v->action.run());
        b.setFilterTouchesWhenObscured(true);
        column.addView(b,new LinearLayout.LayoutParams(-1,-2));
        return b;
    }
    private long now(){return System.currentTimeMillis()/1000L;}
    private boolean authenticatorReady(int types){
        BiometricManager m=getSystemService(BiometricManager.class);
        return m!=null && m.canAuthenticate(types)==BiometricManager.BIOMETRIC_SUCCESS;
    }
    private interface Done {void call(Cipher cipher) throws Exception;}
    private void authenticate(Cipher cipher,String title,Done done,Runnable reset) throws Exception {
        int authenticators=vault.promptAuthenticators();
        if(!active || biometric!=null || !authenticatorReady(authenticators)) {
            status.setText("Secure device authentication is unavailable."); reset.run(); return;
        }
        CancellationSignal signal=new CancellationSignal();
        biometric=signal;cancelReset=reset;
        try {
            BiometricPrompt.Builder builder=new BiometricPrompt.Builder(this).setTitle(title)
                .setAllowedAuthenticators(authenticators).setConfirmationRequired(true);
            // Device credential uses the system's own fallback control. Legacy
            // biometric-only paired keys keep their existing authentication policy.
            if((authenticators & BiometricManager.Authenticators.DEVICE_CREDENTIAL)==0)
                builder.setNegativeButton("Cancel",getMainExecutor(),(d,w)->cancelAuth());
            builder.build().authenticate(new BiometricPrompt.CryptoObject(cipher),signal,getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback(){
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){
                        if(biometric!=signal || signal.isCanceled() || !active) return;
                        biometric=null;cancelReset=null;
                        try {
                            if(result.getCryptoObject()==null || result.getCryptoObject().getCipher()!=cipher)
                                throw new IllegalStateException("Authentication context mismatch");
                            done.call(cipher);
                        } catch(Exception e) {status.setText("Approval failed or expired. Nothing was signed.");}
                        finally {reset.run();}
                    }
                    @Override public void onAuthenticationError(int code,CharSequence message) {
                        if(biometric!=signal) return;
                        biometric=null;cancelReset=null;
                        status.setText("Authentication canceled or unavailable."); reset.run();
                    }
                });
        } catch(RuntimeException e) {
            cancelAuth();
            status.setText("Secure device authentication could not start. Nothing was signed.");
        }
    }
    private void pairingPage(){
        text("Pair a disposable device",22,true);
        text(BuildConfig.OWNER_APPROVAL_LAB ? "Create a disposable key using your Android screen-lock credential. Biometrics are not required." : "Obtain the immutable device ID and HTTPS origin independently from the trusted local administrator. Do not copy them from an incoming request.",14,false);
        EditText device=field("Device UUID",36,false);
        EditText audience=field("https://controller.example",256,false);
        if(BuildConfig.OWNER_APPROVAL_LAB){
            device.setText(LabFixture.DEVICE);device.setEnabled(false);
            audience.setText(LabFixture.ORIGIN);audience.setEnabled(false);
        }
        final Button[] create=new Button[1];
        create[0]=button("Create independent owner key",()->{
            String d=BuildConfig.OWNER_APPROVAL_LAB ? LabFixture.DEVICE : device.getText().toString().trim();
            String a=BuildConfig.OWNER_APPROVAL_LAB ? LabFixture.ORIGIN : audience.getText().toString().trim();
            if(!Review.validPair(d,a)){status.setText("Enter a canonical device UUID and HTTPS origin.");return;}
            try {
                int keyTypes=AuthenticationPolicy.pairingTypes(
                    !BuildConfig.OWNER_APPROVAL_LAB && authenticatorReady(BiometricManager.Authenticators.BIOMETRIC_STRONG),
                    authenticatorReady(BiometricManager.Authenticators.DEVICE_CREDENTIAL));
                Cipher c=vault.beginPair(d,a,keyTypes);
                device.setEnabled(false);audience.setEnabled(false);create[0].setEnabled(false);
                authenticate(c,"Create owner key",verified->{
                    vault.finishPair(verified,d,a);
                    recreate();
                },()->{device.setEnabled(!BuildConfig.OWNER_APPROVAL_LAB);audience.setEnabled(!BuildConfig.OWNER_APPROVAL_LAB);create[0].setEnabled(true);});
            } catch(Exception e){status.setText("No hardware-backed per-use key was created.");}
        });
    }
    private void requestPage(){
        text("Review one administrator operation",22,true);
        text("Paired device: "+vault.device()+"\nController: "+vault.audience(),14,false);
        if(BuildConfig.OWNER_APPROVAL_LAB){
            text("Start a fresh synthetic operation. Deny it or approve once with your screen-lock PIN, pattern or password; no command executes.",14,false);
        } else {
            TextView pub=text("Owner public key (not secret):\n"+vault.publicKey(),13,false);
            pub.setTextIsSelectable(true);
            text("Paste proposal JSON from the independent approver client. This app has no Internet permission and cannot dispatch an operation.",14,false);
            input=field("Proposal JSON",32768,true);
        }
        exact=text("",13,false);
        exact.setTypeface(Typeface.MONOSPACE);
        exact.setTextIsSelectable(true);
        reviewButton=button(BuildConfig.OWNER_APPROVAL_LAB ? "Start test operation" : "Review exact operation",()->{
            invalidateReview();
            try {
                pending=BuildConfig.OWNER_APPROVAL_LAB ? LabFixture.fresh(now()) : Review.prepare(input.getText().toString(),vault.device(),vault.audience(),now());
                exact.setText(pending.payload);
                if(input!=null)input.setEnabled(false);reviewButton.setEnabled(false);
                approve.setEnabled(true);
                status.setText(BuildConfig.OWNER_APPROVAL_LAB ? "Review the synthetic payload. No execution is possible. Expires within 60 seconds." : "Review the entire exact payload. Root operations can modify the whole computer. Expires within 60 seconds.");
            } catch(Exception e){status.setText("Invalid, expired, unsupported or mismatched proposal.");}
        });
        button("Deny / clear",()->{
            cancelAuth();
            invalidateReview();
            status.setText(BuildConfig.OWNER_APPROVAL_LAB ? "DENIED — no signature created." : "Review cleared. No operation signed. Deny the pending request in the approver client.");
        });
        approve=button("Approve once",()->{
            Review captured=pending;
            if(captured==null || captured.expires<=now()){invalidateReview();status.setText("Request expired.");return;}
            approve.setEnabled(false);
            try {
                authenticate(vault.beginApproval(),"Approve exact administrator operation",verified->{
                    if(pending!=captured || !exact.getText().toString().equals(captured.payload))
                        throw new IllegalStateException("Review changed");
                    String envelope=vault.approve(verified,captured,now());
                    invalidateReview();
                    if(BuildConfig.OWNER_APPROVAL_LAB){
                        if(!LabFixture.verify(captured,envelope,vault.publicKey()))throw new IllegalStateException("Lab signature mismatch");
                        output.setText("PASS: exact test signature verified locally. No network or command execution.");
                        status.setText("Approved once using the secure device credential.");
                    } else {
                        output.setText(envelope);
                        status.setText("Signed once. Relay the envelope before expiry. This app did not execute anything.");
                    }
                },()->{if(pending==captured)invalidateReview();});
            } catch(Exception e){invalidateReview();status.setText("Key unavailable; no operation signed.");}
        });
        approve.setEnabled(false);
        output=text("",13,false);
        output.setTypeface(Typeface.MONOSPACE);
        output.setTextIsSelectable(true);
    }
    private void invalidateReview(){
        pending=null;
        if(exact!=null)exact.setText("");
        if(output!=null)output.setText("");
        if(input!=null)input.setEnabled(true);
        if(reviewButton!=null)reviewButton.setEnabled(true);
        if(approve!=null)approve.setEnabled(false);
    }
    private void cancelAuth(){
        CancellationSignal s=biometric;
        Runnable reset=cancelReset;
        biometric=null;cancelReset=null;
        if(s!=null)s.cancel();
        if(reset!=null)reset.run();
    }
    @Override protected void onStart(){super.onStart();active=true;}
    @Override protected void onStop(){
        active=false;cancelAuth();invalidateReview();
        if(input!=null)input.setText("");
        super.onStop();
    }
}
