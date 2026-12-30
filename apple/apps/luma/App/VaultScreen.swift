import SwiftUI
import UIKit

struct VaultScreen: View {
    @Environment(\.scenePhase) private var phase
    @StateObject private var model = VaultModel()

    var body: some View {
        ZStack {
            Palette.ink.ignoresSafeArea()
            if phase != .active {
                LumaMark()
            } else if let selected = model.selected, let code = model.code {
                contents(selected: selected, code: code)
                    .privacySensitive()
                    .task {
                        while !Task.isCancelled {
                            let now = Date()
                            model.tick(at: now)
                            let fraction = now.timeIntervalSince1970.truncatingRemainder(dividingBy: 1)
                            do {
                                try await Task.sleep(for: .seconds(1 - fraction))
                            } catch { return }
                        }
                    }
            } else {
                UnlockScreen(busy: model.busy, message: model.message) {
                    Task { await model.unlock() }
                }
            }
        }
        .preferredColorScheme(.dark)
        .onChange(of: phase) { _, next in model.sceneChanged(next) }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)) { _ in
            model.lock()
        }
    }

    private func contents(selected: LumaEntry, code: LumaCode) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack {
                    Text("Luma").font(.largeTitle.bold())
                    Spacer()
                    Button { model.lock() } label: {
                        Label("Lock", systemImage: "lock.fill")
                            .font(.subheadline.bold())
                            .padding(.horizontal, 16).frame(minHeight: 44)
                            .background(Palette.periwinkle.opacity(0.14), in: Capsule())
                    }
                    .foregroundStyle(Palette.ice)
                    .accessibilityIdentifier("lock")
                }
                CodeCard(issuer: selected.issuer, account: selected.account,
                         value: code.value, remaining: model.remaining, period: selected.period ?? 30)
                VStack(alignment: .leading, spacing: 4) {
                    Text("Sample accounts")
                        .font(.headline)
                        .padding(.bottom, 6)
                    ForEach(model.entries, id: \.id) { entry in
                        Button { model.select(entry) } label: {
                            AccountRow(issuer: entry.issuer, account: entry.account,
                                       pinned: entry.pinned, selected: entry.id == selected.id)
                        }
                        .buttonStyle(.plain)
                        .disabled(entry.period == nil)
                        .accessibilityAddTraits(entry.id == selected.id ? .isSelected : [])
                    }
                }
                Label("Offline demo · Read only", systemImage: "lock.shield")
                    .font(.footnote)
                    .foregroundStyle(Palette.ice.opacity(0.8))
            }
            .padding(22)
        }
    }
}
