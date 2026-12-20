import SwiftUI
import UIKit

struct LicenseActivationView: View {
    @ObservedObject var manager: LicenseManager
    @State private var key = ""
    @State private var popIn = false
    @State private var brandIn = false
    @State private var glowPulse = false
    @State private var ringSpin = false
    @State private var shake: CGFloat = 0
    @FocusState private var keyFocused: Bool

    var body: some View {
        ZStack {
            LoginBackdrop()
                .ignoresSafeArea()

            ScrollViewReader { proxy in
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 0) {
                        Color.clear.frame(height: 26)

                        brandMark
                            .padding(.bottom, 22)
                            .opacity(brandIn ? 1 : 0)
                            .offset(y: brandIn ? 0 : 14)
                            .scaleEffect(brandIn ? 1 : 0.92)

                        popupCard
                            .padding(.horizontal, 20)
                            .opacity(popIn ? 1 : 0)
                            .scaleEffect(popIn ? 1 : 0.86, anchor: .center)
                            .offset(y: popIn ? 0 : 34)
                            .id("activation-card")

                        Text("VESPER • SECURE LICENSE CHECK")
                            .font(.system(size: 9, weight: .bold, design: .rounded))
                            .tracking(1.2)
                            .foregroundStyle(.white.opacity(0.34))
                            .padding(.top, 18)
                            .padding(.horizontal, 20)
                            .opacity(popIn ? 1 : 0)

                        Color.clear.frame(height: 28)
                    }
                    .frame(maxWidth: .infinity)
                }
                .scrollDismissesKeyboard(.interactively)
                .onChange(of: keyFocused) { focused in
                    guard focused else { return }
                    withAnimation(.spring(response: 0.45, dampingFraction: 0.86)) {
                        proxy.scrollTo("activation-card", anchor: .center)
                    }
                }
            }
        }
        .onAppear {
            if key.isEmpty, let savedKey = manager.rememberedKey() {
                key = savedKey
            }
            withAnimation(.spring(response: 0.70, dampingFraction: 0.82)) {
                brandIn = true
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) {
                withAnimation(.spring(response: 0.66, dampingFraction: 0.78)) {
                    popIn = true
                }
            }
            glowPulse = true
            ringSpin = true
        }
        .onChange(of: manager.message) { _ in
            guard manager.message != nil, !manager.isBusy, !manager.isActive else { return }
            withAnimation(.linear(duration: 0.38)) {
                shake += 1
            }
        }
        .onChange(of: manager.isActive) { active in
            guard active else { return }
            UINotificationFeedbackGenerator().notificationOccurred(.success)
        }
        .preferredColorScheme(.dark)
    }

    // MARK: - Brand

    private var brandMark: some View {
        VStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(AppTheme.accent.opacity(glowPulse ? 0.26 : 0.10))
                    .frame(width: 132, height: 132)
                    .blur(radius: 26)
                    .animation(.easeInOut(duration: 2.8).repeatForever(autoreverses: true), value: glowPulse)

                Circle()
                    .stroke(AppTheme.borderStrong, lineWidth: 1)
                    .frame(width: 104, height: 104)

                Circle()
                    .trim(from: 0.04, to: 0.52)
                    .stroke(
                        AngularGradient(
                            colors: [AppTheme.accent, AppTheme.secondaryAccent, AppTheme.accent.opacity(0.05), AppTheme.accent],
                            center: .center
                        ),
                        style: StrokeStyle(lineWidth: 2.6, lineCap: .round)
                    )
                    .frame(width: 112, height: 112)
                    .rotationEffect(.degrees(ringSpin ? 360 : 0))
                    .animation(.linear(duration: 9).repeatForever(autoreverses: false), value: ringSpin)

                Image("VesperLogo")
                    .resizable()
                    .scaledToFill()
                    .frame(width: 84, height: 84)
                    .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 24, style: .continuous)
                            .stroke(AppTheme.secondaryAccent.opacity(0.85), lineWidth: 1.5)
                    )
                    .shadow(color: AppTheme.accent.opacity(glowPulse ? 0.45 : 0.20), radius: glowPulse ? 22 : 10)
                    .animation(.easeInOut(duration: 2.8).repeatForever(autoreverses: true), value: glowPulse)
            }
            .frame(height: 128)

            VStack(spacing: 5) {
                Text("VESPER")
                    .font(.system(size: 27, weight: .black, design: .rounded))
                    .tracking(2.4)
                    .foregroundStyle(AppTheme.paper)
                Text("LICENSE ACCESS")
                    .font(.system(size: 11, weight: .black, design: .rounded))
                    .tracking(2.6)
                    .foregroundStyle(AppTheme.secondaryAccent)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("VESPER")
    }

    // MARK: - Popup card

    private var popupCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                VesperIconTile(icon: manager.isBusy ? "arrow.triangle.2.circlepath" : "lock.shield.fill", size: 44)
                    .rotationEffect(.degrees(manager.isBusy ? 180 : 0))
                    .animation(.easeInOut(duration: 0.40), value: manager.isBusy)

                VStack(alignment: .leading, spacing: 3) {
                    Text(manager.isBusy ? "VERIFYING LICENSE" : "LICENSE REQUIRED")
                        .font(.system(size: 14, weight: .black, design: .rounded))
                        .tracking(0.5)
                        .foregroundStyle(AppTheme.paper)
                    Text("VESPER • LICENSE")
                        .font(.system(size: 9, weight: .bold, design: .rounded))
                        .tracking(1.4)
                        .foregroundStyle(AppTheme.secondaryAccent)
                }
                Spacer(minLength: 0)
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 18, weight: .bold))
                    .foregroundStyle(AppTheme.accent.opacity(0.85))
            }

            Text("Enter your license key to unlock VESPER.")
                .font(.system(size: 13, weight: .medium, design: .rounded))
                .foregroundStyle(AppTheme.muted)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 8) {
                Text("LICENSE KEY")
                    .font(.system(size: 9, weight: .black, design: .rounded))
                    .tracking(1.6)
                    .foregroundStyle(AppTheme.secondaryAccent)

                HStack(spacing: 10) {
                    Image(systemName: "key.horizontal.fill")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(keyFocused ? AppTheme.secondaryAccent : AppTheme.muted)
                    TextField("Enter license key", text: $key)
                        .focused($keyFocused)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .onSubmit { activate() }
                        .font(.system(size: 15, weight: .medium, design: .monospaced))
                        .foregroundStyle(AppTheme.paper)
                        .tint(AppTheme.accent)
                        .accessibilityIdentifier("license-field")
                }
                .padding(.horizontal, 14)
                .frame(height: 54)
                .background(AppTheme.rowBackground, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 15, style: .continuous)
                        .stroke(
                            keyFocused ? AppTheme.accent.opacity(0.90) : AppTheme.border,
                            lineWidth: keyFocused ? 1.5 : 1
                        )
                )
                .shadow(color: keyFocused ? AppTheme.accent.opacity(0.24) : .clear, radius: 12)
                .animation(.easeOut(duration: 0.22), value: keyFocused)
            }

            HStack(spacing: 5) {
                Text("You don't have a key?")
                    .foregroundStyle(AppTheme.muted)
                Button("Contact") {
                    if let url = URL(string: "https://discord.gg/VqkjH4pJv") {
                        UIApplication.shared.open(url)
                    }
                }
                .fontWeight(.black)
                .foregroundStyle(AppTheme.secondaryAccent)
                .accessibilityIdentifier("license-contact-owner")
            }
            .font(.system(size: 12, weight: .semibold, design: .rounded))
            .frame(maxWidth: .infinity, alignment: .center)

            Button(action: activate) {
                HStack(spacing: 9) {
                    if manager.isBusy {
                        ProgressView().tint(AppTheme.ink)
                    } else {
                        Image(systemName: "arrow.right.circle.fill")
                    }
                    Text(manager.isBusy ? "VERIFYING…" : "VERIFY AND CONTINUE")
                }
                .font(.system(size: 13, weight: .black, design: .rounded))
                .tracking(0.5)
                .foregroundStyle(AppTheme.ink)
                .frame(maxWidth: .infinity, minHeight: 54)
                .background(
                    LinearGradient(
                        colors: [AppTheme.secondaryAccent, AppTheme.accent],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .stroke(AppTheme.secondaryAccent.opacity(0.60), lineWidth: 1)
                )
                .shadow(color: AppTheme.accent.opacity(0.34), radius: 16, y: 7)
            }
            .buttonStyle(VesperPressStyle())
            .disabled(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || manager.isBusy)
            .opacity(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? 0.50 : 1)
            .animation(.easeOut(duration: 0.20), value: manager.isBusy)
            .animation(.easeOut(duration: 0.20), value: key.isEmpty)

            if let message = manager.message {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: manager.isActive ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(manager.isActive ? AppTheme.success : AppTheme.secondaryAccent)
                        .padding(.top, 1)
                    Text(message)
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                        .foregroundStyle(AppTheme.paper.opacity(0.95))
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
                .background(
                    (manager.isActive ? AppTheme.success : AppTheme.accent).opacity(0.12),
                    in: RoundedRectangle(cornerRadius: 13, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .stroke((manager.isActive ? AppTheme.success : AppTheme.accent).opacity(0.32), lineWidth: 1)
                )
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(20)
        .background(
            LinearGradient(
                colors: [Color(red: 0.105, green: 0.098, blue: 0.105), Color(red: 0.065, green: 0.065, blue: 0.075)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            ),
            in: RoundedRectangle(cornerRadius: 26, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 26, style: .continuous)
                .stroke(
                    LinearGradient(
                        colors: [
                            AppTheme.secondaryAccent.opacity(0.55),
                            AppTheme.border,
                            AppTheme.accent.opacity(0.35)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )
        )
        .shadow(color: Color.black.opacity(0.55), radius: 28, x: 0, y: 16)
        .shadow(color: AppTheme.accent.opacity(0.14), radius: 26, x: 0, y: 8)
        .modifier(VesperShakeEffect(animatableData: shake))
        .animation(.spring(response: 0.35, dampingFraction: 0.82), value: manager.message)
    }

    private func activate() {
        keyFocused = false
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        manager.activate(key: key)
    }
}

private struct VesperPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .brightness(configuration.isPressed ? -0.04 : 0)
            .animation(.spring(response: 0.25, dampingFraction: 0.80), value: configuration.isPressed)
    }
}

private struct VesperShakeEffect: GeometryEffect {
    var travel: CGFloat = 7
    var animatableData: CGFloat

    func effectValue(size: CGSize) -> ProjectionTransform {
        let offset = travel * CGFloat(sin(Double(animatableData) * Double.pi * 4))
        return ProjectionTransform(CGAffineTransform(translationX: offset, y: 0))
    }
}

/// Dark backdrop with two slow amber glows (low-cost: blurred circles, no canvases).
struct LoginBackdrop: View {
    @State private var drift = false

    var body: some View {
        ZStack {
            AppTheme.pageBackground

            LinearGradient(
                colors: [
                    Color(red: 0.12, green: 0.075, blue: 0.035).opacity(0.70),
                    AppTheme.pageBackground.opacity(0.30),
                    AppTheme.pageBackground
                ],
                startPoint: .topTrailing,
                endPoint: .bottomLeading
            )

            Circle()
                .fill(AppTheme.accent.opacity(0.20))
                .frame(width: 270, height: 270)
                .blur(radius: 60)
                .offset(x: drift ? 130 : -120, y: drift ? -270 : -210)

            Circle()
                .fill(AppTheme.accentDeep.opacity(0.22))
                .frame(width: 230, height: 230)
                .blur(radius: 60)
                .offset(x: drift ? -125 : 115, y: drift ? 300 : 235)
        }
        .animation(.easeInOut(duration: 9).repeatForever(autoreverses: true), value: drift)
        .onAppear { drift = true }
    }
}
