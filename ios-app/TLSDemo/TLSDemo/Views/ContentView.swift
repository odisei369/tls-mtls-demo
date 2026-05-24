import SwiftUI

struct ContentView: View {
    @StateObject private var viewModel = DemoViewModel()

    var body: some View {
        TabView {
            NavigationView {
                TLSDemoView(viewModel: viewModel)
                    .navigationTitle("TLS")
            }
            .tabItem {
                Label("TLS", systemImage: "lock")
            }

            NavigationView {
                MTLSDemoView(viewModel: viewModel)
                    .navigationTitle("mTLS")
            }
            .tabItem {
                Label("mTLS", systemImage: "lock.rotation")
            }

            NavigationView {
                SEDemoView(viewModel: viewModel)
                    .navigationTitle("Secure Enclave")
            }
            .tabItem {
                Label("SE", systemImage: "cpu")
            }
        }
    }
}
