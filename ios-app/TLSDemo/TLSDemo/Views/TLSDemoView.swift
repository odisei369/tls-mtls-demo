import SwiftUI

struct TLSDemoView: View {
    @ObservedObject var viewModel: DemoViewModel

    var body: some View {
        VStack(spacing: 16) {
            Text("Regular TLS")
                .font(.title2.bold())

            Text("Connects to the server and verifies its certificate against our custom CA. Only the server proves its identity.")
                .font(.caption)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)

            Button {
                viewModel.connectTLS()
            } label: {
                HStack {
                    if viewModel.tlsLoading {
                        ProgressView()
                            .tint(.white)
                    }
                    Text("Connect")
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.tlsLoading)
            .padding(.horizontal)

            LogConsole(entries: viewModel.tlsLogs)
                .padding(.horizontal)

            Spacer()
        }
        .padding(.top)
    }
}
