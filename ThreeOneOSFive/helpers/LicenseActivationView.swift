import SwiftUI
import UIKit

/// Purple neon popup login: dripping neon crown, glowing VESPER emblem and a single key field.
struct LicenseActivationView: View {
    @ObservedObject var manager: LicenseManager
    @State private var key = ""
    @State private var entered = false
    @State private var glow = false
    @State private var shake: CGFloat = 0
    @FocusState private var keyFocused: Bool

    private let violet = Color(red: 0.62, green: 0.38, blue: 1.0)
    private let violetBright = Color(red: 0.82, green: 0.64, blue: 1.0)
    private let violetDeep = Color(red: 0.34, green: 0.15, blue: 0.60)

    var body: some View {
        ZStack {
            PurpleNeonBackdrop()

            GeometryReader { geo in
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 0) {
                        NeonDrips()
                            .frame(height: 76)
                            .padding(.horizontal, -14)

                        emblem
                            .padding(.top, 8)

                        Text("ULTRA EGO VSP")
                            .font(.system(size: 17, weight: .black, design: .rounded))
                            .tracking(6)
                            .foregroundStyle(
                                LinearGradient(
                                    colors: [violetBright, violet],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                            .shadow(color: violet.opacity(0.85), radius: 12)
                            .padding(.top, 2)
                            .overlay(
                                Text("BY YAGAMIxIOS")
                                    .font(.system(size: 7, weight: .black, design: .rounded))
                                    .tracking(1.8)
                                    .offset(y: 11)
                                    .foregroundStyle(.white.opacity(0.55))
                            )

                        form
                            .padding(.horizontal, 22)
                            .padding(.top, 20)

                        footer
                            .padding(.top, 16)

                        Color.clear.frame(height: 30)
                    }
                    .frame(maxWidth: .infinity, minHeight: geo.size.height, alignment: .top)
                    .opacity(entered ? 1 : 0)
                    .scaleEffect(entered ? 1 : 0.92)
                    .offset(y: entered ? 0 : 28)
                }
                .scrollDismissesKeyboard(.interactively)
            }
        }
        .onAppear {
            if key.isEmpty, let savedKey = manager.rememberedKey() {
                key = savedKey
            }
            withAnimation(.spring(response: 0.72, dampingFraction: 0.80)) {
                entered = true
            }
            glow = true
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

    // MARK: - Emblem

    private var emblem: some View {
        ZStack {
            Image("VesperEmblem")
                .resizable()
                .scaledToFit()
                .frame(width: 240, height: 190)
                .colorMultiply(violet)
                .blur(radius: 18)
                .opacity(glow ? 0.65 : 0.35)
                .animation(.easeInOut(duration: 2.6).repeatForever(autoreverses: true), value: glow)

            Image("VesperEmblem")
                .resizable()
                .scaledToFit()
                .frame(width: 232, height: 184)
                .colorMultiply(violetBright)
                .shadow(color: violet.opacity(0.90), radius: 16)
                .shadow(color: violet.opacity(0.45), radius: 34)
                .scaleEffect(glow ? 1.03 : 0.99)
                .animation(.easeInOut(duration: 2.6).repeatForever(autoreverses: true), value: glow)
        }
        .frame(height: 196)
        .overlay {
            Image("VSPCharacter")
                .resizable()
                .scaledToFit()
                .frame(width: 142, height: 142)
                .shadow(color: violet.opacity(0.62), radius: 14, y: 8)
                .rotation3DEffect(
                    .degrees(entered ? 0 : 16),
                    axis: (x: 0.12, y: 1, z: 0),
                    perspective: 0.72
                )
                .scaleEffect(entered ? 1 : 0.72)
                .opacity(entered ? 1 : 0)
                .offset(x: 78, y: 40)
                .animation(.spring(response: 0.78, dampingFraction: 0.76), value: entered)
                .accessibilityHidden(true)
        }
        .accessibilityHidden(true)
    }

    // MARK: - Form

    private var form: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Enter your key")
                .font(.system(size: 13, weight: .bold, design: .rounded))
                .foregroundStyle(.white.opacity(0.94))

            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [violet, violetDeep],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 30, height: 30)
                        .shadow(color: violet.opacity(0.7), radius: 6)
                    Image(systemName: "key.fill")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(.white)
                }

                TextField("LICENSE-XXXX-XXXX", text: $key)
                    .focused($keyFocused)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onSubmit { activate() }
                    .font(.system(size: 15, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.white)
                    .tint(violetBright)
                    .accessibilityIdentifier("license-field")
            }
            .padding(.horizontal, 12)
            .frame(height: 54)
            .background(Color.black.opacity(0.42), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(keyFocused ? violetBright.opacity(0.95) : violet.opacity(0.28), lineWidth: keyFocused ? 1.5 : 1)
            )
            .shadow(color: keyFocused ? violet.opacity(0.42) : .clear, radius: 14)
            .animation(.easeOut(duration: 0.22), value: keyFocused)

            Button(action: activate) {
                HStack(spacing: 10) {
                    if manager.isBusy {
                        ProgressView().tint(.white)
                    }
                    Text(manager.isBusy ? "VERIFYING…" : "Sign in")
                    if !manager.isBusy {
                        Image(systemName: "arrow.right")
                    }
                }
                .font(.system(size: 15, weight: .bold, design: .rounded))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity, minHeight: 52)
                .background(
                    LinearGradient(
                        colors: [Color(red: 0.22, green: 0.17, blue: 0.31), Color(red: 0.11, green: 0.09, blue: 0.17)],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(violet.opacity(0.48), lineWidth: 1)
                )
                .shadow(color: violet.opacity(0.30), radius: 16, y: 6)
            }
            .buttonStyle(VesperNeonPressStyle())
            .disabled(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || manager.isBusy)
            .opacity(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? 0.50 : 1)
            .animation(.easeOut(duration: 0.20), value: manager.isBusy)
            .animation(.easeOut(duration: 0.20), value: key.isEmpty)
            .padding(.top, 8)

            if let message = manager.message {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: manager.isActive ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(manager.isActive ? Color(red: 0.50, green: 0.90, blue: 0.68) : violetBright)
                        .padding(.top, 1)
                    Text(message)
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                        .foregroundStyle(.white.opacity(0.95))
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(violet.opacity(0.14), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .stroke(violet.opacity(0.38), lineWidth: 1)
                )
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 20)
        .background(
            LinearGradient(
                colors: [Color(red: 0.085, green: 0.07, blue: 0.12), Color(red: 0.045, green: 0.038, blue: 0.07)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            ),
            in: RoundedRectangle(cornerRadius: 20, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(
                    LinearGradient(
                        colors: [violet.opacity(0.85), violetDeep.opacity(0.35), violet.opacity(0.60)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1.2
                )
        )
        .shadow(color: Color.black.opacity(0.60), radius: 26, y: 14)
        .shadow(color: violet.opacity(0.22), radius: 26, y: 4)
        .rotation3DEffect(
            .degrees(entered ? 0 : -10),
            axis: (x: 1, y: 0, z: 0),
            perspective: 0.78
        )
        .modifier(VesperNeonShake(animatableData: shake))
        .animation(.spring(response: 0.35, dampingFraction: 0.82), value: manager.message)
    }

    private var footer: some View {
        HStack(spacing: 6) {
            Text("No account?")
                .foregroundStyle(.white.opacity(0.56))
            Button {
                if let url = URL(string: "https://t.me/YAGAMIxIOS") {
                    UIApplication.shared.open(url)
                }
            } label: {
                Text("BUY KEY")
                    .fontWeight(.heavy)
                    .foregroundStyle(violetBright)
                    .shadow(color: violet.opacity(0.85), radius: 8)
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("license-contact-owner")
        }
        .font(.system(size: 13, weight: .semibold, design: .rounded))
        .frame(maxWidth: .infinity, alignment: .center)
    }

    private func activate() {
        keyFocused = false
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        manager.activate(key: key)
    }
}

// MARK: - Neon building blocks

private struct NeonDrips: View {
    @State private var shimmer = false
    private let lengths: [CGFloat] = [0.34, 0.60, 0.88, 0.48, 0.76, 0.42, 1.0, 0.54, 0.82, 0.38, 0.68, 0.46]

    var body: some View {
        GeometryReader { geo in
            let width = geo.size.width
            let height = geo.size.height
            let count = lengths.count
            let slot = width / CGFloat(count)
            ZStack(alignment: .topLeading) {
                LinearGradient(
                    colors: [Color(red: 0.52, green: 0.28, blue: 0.95), Color(red: 0.86, green: 0.68, blue: 1.0)],
                    startPoint: .top,
                    endPoint: .bottom
                )
                .frame(width: width, height: 6)

                ForEach(0..<count, id: \.self) { index in
                    let dripWidth = slot * 0.66
                    Capsule(style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color(red: 0.55, green: 0.30, blue: 0.98), Color(red: 0.88, green: 0.72, blue: 1.0)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                        )
                        .frame(width: dripWidth, height: height * lengths[index])
                        .offset(x: slot * CGFloat(index) + (slot - dripWidth) / 2)
                        .shadow(color: Color(red: 0.62, green: 0.36, blue: 1.0).opacity(0.90), radius: 9)
                }
            }
            .opacity(shimmer ? 0.84 : 1)
            .animation(.easeInOut(duration: 2.4).repeatForever(autoreverses: true), value: shimmer)
        }
        .onAppear { shimmer = true }
        .accessibilityHidden(true)
    }
}

private struct PurpleNeonBackdrop: View {
    @State private var drift = false
    private let sparks: [(x: CGFloat, y: CGFloat, size: CGFloat)] = [
        (132, -250, 7), (148, -120, 5), (-140, -180, 6),
        (120, 60, 4), (-128, 150, 6), (138, 250, 5), (-90, -290, 4)
    ]

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [
                    Color(red: 0.085, green: 0.05, blue: 0.15),
                    Color(red: 0.035, green: 0.028, blue: 0.06),
                    Color(red: 0.015, green: 0.012, blue: 0.025)
                ],
                startPoint: .top,
                endPoint: .bottom
            )

            Circle()
                .fill(Color(red: 0.45, green: 0.22, blue: 0.88).opacity(0.34))
                .frame(width: 320, height: 320)
                .blur(radius: 80)
                .offset(x: -130, y: drift ? -230 : -165)

            Circle()
                .fill(Color(red: 0.58, green: 0.26, blue: 0.96).opacity(0.20))
                .frame(width: 260, height: 260)
                .blur(radius: 70)
                .offset(x: 140, y: drift ? 250 : 190)

            ForEach(0..<sparks.count, id: \.self) { index in
                let spark = sparks[index]
                Image(systemName: "triangle.fill")
                    .font(.system(size: spark.size))
                    .foregroundStyle(Color(red: 0.68, green: 0.46, blue: 1.0).opacity(0.55))
                    .rotationEffect(.degrees(90))
                    .offset(x: spark.x, y: spark.y + (drift ? -16 : 16))
                    .shadow(color: Color(red: 0.62, green: 0.40, blue: 1.0).opacity(0.85), radius: 6)
            }
        }
        .ignoresSafeArea()
        .animation(.easeInOut(duration: 8).repeatForever(autoreverses: true), value: drift)
        .onAppear { drift = true }
    }
}

private struct VesperNeonPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .brightness(configuration.isPressed ? -0.04 : 0)
            .animation(.spring(response: 0.25, dampingFraction: 0.80), value: configuration.isPressed)
    }
}

private struct VesperNeonShake: GeometryEffect {
    var travel: CGFloat = 7
    var animatableData: CGFloat

    func effectValue(size: CGSize) -> ProjectionTransform {
        let offset = travel * CGFloat(sin(Double(animatableData) * Double.pi * 4))
        return ProjectionTransform(CGAffineTransform(translationX: offset, y: 0))
    }
}
