#if canImport(SwiftUI)
import CommandCoreAgentCore
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// SwiftUI companion UI for CommandCore iOS/iPadOS Agent.
/// Supports device-initiated Ed25519 enrollment, one-click verification code copy,
/// and foreground telemetry + sandboxed filesystem execution.
public struct CommandCoreAgentView: View {
    @State private var serverOrigin = "https://commandcore.app"
    @State private var deviceName = "My iPhone"
    @State private var localCeiling = "STANDARD"
    @State private var statusText = "Ready to enroll with your CommandCore control plane."
    @State private var verificationCode: String?
    @State private var verificationUri: URL?
    @State private var copiedBanner = false
    @State private var isEnrolling = false

    private let enrollmentClient = EnrollmentClient()
    private let keyPair = ProtocolV1.generateKeyPair()

    public init() {}

    public var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Control Plane")) {
                    TextField("Server URL", text: $serverOrigin)
                        .autocorrectionDisabled()
                    TextField("Device Name", text: $deviceName)
                    Picker("Permission Ceiling", selection: $localCeiling) {
                        Text("STANDARD (telemetry + sandboxed R/W)").tag("STANDARD")
                        Text("READ_ONLY (telemetry + sandboxed read)").tag("READ_ONLY")
                    }
                }

                if let code = verificationCode {
                    Section(header: Text("Verification Code")) {
                        HStack {
                            Text(code)
                                .font(.system(.title2, design: .monospaced).bold())
                            Spacer()
                            Button(copiedBanner ? "Copied" : "Copy Code") {
                                #if canImport(UIKit)
                                UIPasteboard.general.string = code
                                #endif
                                copiedBanner = true
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        if let uri = verificationUri {
                            HStack {
                                Button("Copy Approval Link") {
                                    #if canImport(UIKit)
                                    UIPasteboard.general.string = uri.absoluteString
                                    #endif
                                }
                                .buttonStyle(.bordered)
                                Spacer()
                                Link("Open Approval Link", destination: uri)
                            }
                        }
                    }
                }

                Section(header: Text("Status")) {
                    Text(statusText)
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    Button(isEnrolling ? "Enrolling…" : "Enroll & Connect") {
                        Task { await startEnrollment() }
                    }
                    .disabled(isEnrolling)
                }
            }
            .navigationTitle("CommandCore Agent")
        }
    }

    private func startEnrollment() async {
        isEnrolling = true
        statusText = "Starting enrollment…"
        do {
            let session = try await enrollmentClient.startEnrollment(
                serverOrigin: serverOrigin,
                displayName: deviceName,
                hostname: deviceName.replacingOccurrences(of: " ", with: "-"),
                architecture: "arm64",
                localCeiling: localCeiling,
                keyPair: keyPair,
                capabilities: AgentSocketClient.defaultCapabilities(localMaxProfile: localCeiling)
            )
            verificationCode = session.verificationCode
            verificationUri = URL(string: session.verificationUri)
            copiedBanner = false
            statusText = "Waiting for approval in Workspace…"
        } catch {
            statusText = "Enrollment failed: \(error.localizedDescription)"
        }
        isEnrolling = false
    }
}
#endif
