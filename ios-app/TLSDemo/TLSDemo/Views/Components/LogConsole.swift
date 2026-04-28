import SwiftUI

struct LogConsole: View {
    let entries: [LogEntry]

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 6) {
                    ForEach(entries) { entry in
                        HStack(alignment: .top, spacing: 8) {
                            icon(for: entry.level)
                                .font(.system(.caption, design: .monospaced))
                            Text(entry.message)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(color(for: entry.level))
                        }
                        .id(entry.id)
                    }
                }
                .padding(.horizontal)
            }
            .onChange(of: entries.count) { _ in
                if let last = entries.last {
                    withAnimation {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity)
        .background(Color(.systemGroupedBackground))
        .cornerRadius(12)
    }

    private func icon(for level: LogLevel) -> some View {
        switch level {
        case .info:    return Text("→").foregroundColor(.secondary)
        case .success: return Text("✓").foregroundColor(.green)
        case .error:   return Text("✗").foregroundColor(.red)
        }
    }

    private func color(for level: LogLevel) -> Color {
        switch level {
        case .info:    return .primary
        case .success: return .green
        case .error:   return .red
        }
    }
}
