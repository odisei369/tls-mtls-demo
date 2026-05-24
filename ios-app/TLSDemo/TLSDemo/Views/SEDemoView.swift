import SwiftUI

struct SEDemoView: View {
    @ObservedObject var viewModel: DemoViewModel

    var body: some View {
        VStack(spacing: 16) {
            Text("Secure Enclave mTLS")
                .font(.title2.bold())

            Text("Generates an EC P-256 key inside the Secure Enclave, requests a certificate from the provisioning server, and connects with mTLS — the private key never leaves the chip.")
                .font(.caption)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)

            backendBadge
            statusBadge

            HStack(spacing: 12) {
                Button {
                    viewModel.provisionSE()
                } label: {
                    HStack {
                        if viewModel.seLoading && !viewModel.seProvisioned {
                            ProgressView().tint(.white)
                        }
                        Text(viewModel.seProvisioned ? "Re-provision" : "Provision")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.seLoading)

                Button {
                    viewModel.connectSE()
                } label: {
                    HStack {
                        if viewModel.seLoading && viewModel.seProvisioned {
                            ProgressView()
                        }
                        Text("Connect")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.seLoading || !viewModel.seProvisioned)
            }
            .padding(.horizontal)

            Button(role: .destructive) {
                viewModel.resetSE()
            } label: {
                Text("Reset (delete SE key + cert)")
                    .font(.caption)
            }
            .disabled(viewModel.seLoading)

            LogConsole(entries: viewModel.seLogs)
                .padding(.horizontal)

            Spacer()
        }
        .padding(.top)
        .onAppear { viewModel.refreshSEState() }
    }

    private var backendBadge: some View {
        HStack(spacing: 6) {
            Image(systemName: viewModel.seBackend == .hardware ? "cpu" : "laptopcomputer")
            Text(viewModel.seBackend.label)
                .font(.caption.bold())
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(viewModel.seBackend == .hardware ? Color.green.opacity(0.15) : Color.orange.opacity(0.15))
        .cornerRadius(8)
    }

    private var statusBadge: some View {
        HStack(spacing: 6) {
            Image(systemName: viewModel.seProvisioned ? "checkmark.seal.fill" : "questionmark.circle")
                .foregroundColor(viewModel.seProvisioned ? .green : .secondary)
            Text(viewModel.seProvisioned ? "Identity provisioned" : "Not provisioned")
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }
}
