import SwiftUI

struct MTLSDemoView: View {
    @ObservedObject var viewModel: DemoViewModel

    var body: some View {
        VStack(spacing: 16) {
            Text("Mutual TLS")
                .font(.title2.bold())

            Text("Both sides prove identity. The app presents a client certificate from a bundled .p12 file.")
                .font(.caption)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)

            HStack(spacing: 12) {
                Button {
                    viewModel.connectMTLS(withClientCert: true)
                } label: {
                    HStack {
                        if viewModel.mtlsLoading {
                            ProgressView()
                                .tint(.white)
                        }
                        Text("Connect")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.mtlsLoading)

                Button {
                    viewModel.connectMTLS(withClientCert: false)
                } label: {
                    Text("Without Cert")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.mtlsLoading)
            }
            .padding(.horizontal)

            LogConsole(entries: viewModel.mtlsLogs)
                .padding(.horizontal)

            Spacer()
        }
        .padding(.top)
    }
}
