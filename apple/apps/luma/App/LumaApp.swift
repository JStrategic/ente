import SwiftUI

@main
struct LumaApp: App {
    var body: some Scene {
        WindowGroup {
            #if os(iOS)
            VaultScreen()
            #else
            // The portable SwiftUI preview has no Keychain or biometric sensor.
            UnlockScreen(busy: false, message: "Face ID requires an iPhone.", unlock: {})
                .disabled(true)
            #endif
        }
    }
}

enum Palette {
    static let ink = Color(red: 0.055, green: 0.065, blue: 0.13)
    static let periwinkle = Color(red: 173.0 / 255, green: 184.0 / 255, blue: 1)
    static let ice = Color(red: 188.0 / 255, green: 223.0 / 255, blue: 1)
}

struct LumaMark: View {
    var body: some View {
        ZStack {
            Circle().stroke(Palette.periwinkle.opacity(0.18), lineWidth: 1)
                .frame(width: 168, height: 168)
            Circle().stroke(Palette.ice.opacity(0.30), lineWidth: 1)
                .frame(width: 132, height: 132)
            Circle().fill(LinearGradient(colors: [Palette.ice, Palette.periwinkle],
                                          startPoint: .topLeading, endPoint: .bottomTrailing))
                .frame(width: 94, height: 94)
            Circle().fill(Palette.ink)
                .frame(width: 76, height: 76).offset(x: 16, y: -11)
            Circle().fill(Palette.ice).frame(width: 14, height: 14).offset(x: 18, y: -12)
            Circle().fill(Palette.periwinkle).frame(width: 8, height: 8).offset(x: 64, y: 20)
            Circle().fill(Palette.ice).frame(width: 6, height: 6).offset(x: -53, y: -65)
        }
        .accessibilityHidden(true)
    }
}

struct UnlockScreen: View {
    let busy: Bool
    let message: String?
    let unlock: () -> Void

    var body: some View {
        ZStack {
            Palette.ink.ignoresSafeArea()
            VStack(spacing: 16) {
                Spacer()
                LumaMark()
                Text("Luma")
                    .font(.system(size: 44, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
                Text("Your demo vault is locked")
                    .font(.headline)
                    .foregroundStyle(Palette.ice)
                Spacer()
                if let message {
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(Palette.ice)
                        .multilineTextAlignment(.center)
                }
                Button(action: unlock) {
                    HStack(spacing: 10) {
                        Image(systemName: "faceid")
                        Text(busy ? "Unlocking…" : "Unlock with Face ID")
                    }
                    .font(.headline)
                    .foregroundStyle(Palette.ink)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 18)
                    .background(Palette.periwinkle, in: RoundedRectangle(cornerRadius: 18))
                }
                .buttonStyle(.plain)
                .disabled(busy)
                .accessibilityIdentifier("unlock")
                Text("Sample accounts only · Offline")
                    .font(.footnote)
                    .foregroundStyle(Palette.ice.opacity(0.8))
            }
            .padding(26)
            .frame(maxWidth: 460)
        }
    }
}

struct CodeCard: View {
    let issuer: String
    let account: String
    let value: String
    let remaining: UInt64
    let period: UInt64

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(issuer).font(.title2.bold())
            Text(account).font(.subheadline)
            Text(value)
                .font(.system(size: 52, weight: .semibold, design: .monospaced))
                .lineLimit(1)
                .minimumScaleFactor(0.5)
                .padding(.vertical, 8)
                .accessibilityLabel("Code " + value.map { String($0) }.joined(separator: " "))
            ProgressView(value: Double(remaining), total: Double(period))
                .tint(Palette.ink)
            Text("Refreshes in \(remaining)s")
                .font(.footnote)
                .monospacedDigit()
        }
        .foregroundStyle(Palette.ink)
        .padding(24)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(LinearGradient(colors: [Palette.ice, Palette.periwinkle],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    in: RoundedRectangle(cornerRadius: 28))
    }
}

struct AccountRow: View {
    let issuer: String
    let account: String
    let pinned: Bool
    let selected: Bool

    var body: some View {
        HStack(spacing: 14) {
            Text(String(issuer.prefix(1)))
                .font(.headline)
                .foregroundStyle(Palette.ink)
                .frame(width: 40, height: 40)
                .background(Palette.ice, in: Circle())
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(issuer).font(.headline).foregroundStyle(.white)
                    if pinned {
                        Image(systemName: "pin.fill").font(.caption)
                    }
                }
                Text(account).font(.subheadline)
            }
            Spacer()
            Image(systemName: selected ? "checkmark.circle.fill" : "chevron.right")
        }
        .foregroundStyle(Palette.ice)
        .padding(14)
        .background(Palette.periwinkle.opacity(selected ? 0.16 : 0.05), in: RoundedRectangle(cornerRadius: 16))
    }
}
