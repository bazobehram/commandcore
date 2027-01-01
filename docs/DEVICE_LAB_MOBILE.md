# Android and macOS Device Lab

This bounded, read-only GitHub Actions workflow is separate from preview
publication. It tests a debug Android APK and unsigned macOS candidates
built from the exact workflow commit; no production credentials, signing
keys, personal machines or live API are used.

Android API 26, 30, 33, 35, and 36 (x86_64 emulators): install the actual
APK, launch its UI, verify fresh Standard ceiling and optional permissions
not granted, select Read Only, restart and verify persisted identity and
profile, reject malformed server input, uninstall and reinstall with a fresh
identity. This is first-run UI evidence, not proof of remote enrollment,
Android ARM phones, real permission grant/denial dialogs, foreground-service
survival, OEM battery restrictions, or production APK signing.

macOS 15/26 Intel and Apple Silicon: local candidate installation, real
device-initiated enrollment against a disposable localhost server, LaunchAgent
bootstrap, MCP file read/write and shell, READ_ONLY and FULL_CONTROL-ceiling
rejections, actual LaunchAgent process replacement and MCP reconnection,
revocation and cached-selection denial, complete scoped uninstall, then a second
installer run, fresh identity with actual MCP reconnect, and second cleanup. No notarization, TCC/GUI permissions,
privileged helper or machine reboot claim. A missing GUI launchd domain or
unsupported runtime is a failed/not-tested gate, not support.

Each job emits a JSON evidence artifact including source commit, exact
observed platform/version/architecture, candidate digest and completed
checks. No evidence is considered PASS without the actual job and checks.

Android API 35 has two independent fresh-emulator jobs; both must pass. Native display geometry is configured before boot, and the test waits for an interactive window before installing. This tests the emulator-readiness hypothesis without skipping or retrying any application assertion. Failures record bounded window-focus and resumed-activity classifications separately. A running process alone never counts as a UI pass.

The emulator must also answer a framework package-manager query before install. APK installation/reinstallation uses a single bounded 180-second operation (other adb calls retain the 45-second default); install, launch and reinstall phases are recorded separately. No failed operation is retried to turn it into a pass.

An intermittent API 35 first-launch timeout persisted despite native display and package-manager readiness. The lab now records bounded classifications of the actual launch, UI dump outcomes, candidate-node counts and expected-label booleans, and candidate-window surface/draw state. Raw window dumps, UI hierarchies and logs are not published. A label is accepted only in the candidate package. This is diagnostic evidence, not a claim that the intermittent issue is fixed.

To distinguish foreground instability from app UI defects, the runner recognizes fixed overlay/launcher categories, waits for the actual launcher before installing, and avoids sending legacy MENU to modern unlocked launchers. The first-run label and two permission controls are observed together in a single candidate hierarchy. Individual assertions have specific messages. A first-launch failure may include a PNG of the fresh disposable test emulator, before any enrollment or external account action (no customer screens or credentials); no raw XML or window dumps are stored. This evidence does not establish a product defect or promise that the flake is resolved.
