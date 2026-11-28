import SwiftUI
import WebKit
import LocalAuthentication
import FirebaseCore
import FirebaseMessaging
import UserNotifications

// MARK: - Config
private let miranAPIKey = "AIzaSyA0DI0Jyl3gG32kLaJ8MEg3LkcsDQgySG0"
private let miranProject = "miran-handmade"
private let adminURL = URL(string: "https://miran-handmade.web.app/admin")!
private let cream = Color(red: 1.0, green: 0.965, blue: 0.918) // #FFF6EA
private let brand = Color(red: 0.431, green: 0.129, blue: 0.196) // #6E2132

// MARK: - Stored auth (matches the web panel's miran_admin_auth shape)
struct StoredAuth: Codable {
    var idToken: String
    var refreshToken: String
    var exp: TimeInterval // seconds since epoch (native side)
}

enum AuthStore {
    private static let key = "miran_admin_auth_native_v1"
    static func load() -> StoredAuth? {
        guard let d = UserDefaults.standard.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(StoredAuth.self, from: d)
    }
    static func save(_ a: StoredAuth) {
        if let d = try? JSONEncoder().encode(a) { UserDefaults.standard.set(d, forKey: key) }
    }
    static func clear() { UserDefaults.standard.removeObject(forKey: key) }
    static func clearWebSession() {
        let types: Set<String> = [WKWebsiteDataTypeLocalStorage, WKWebsiteDataTypeIndexedDBDatabases]
        WKWebsiteDataStore.default().removeData(ofTypes: types, modifiedSince: .distantPast) {}
    }
}

// MARK: - Identity Toolkit REST
enum AuthAPI {
    static func signIn(email: String, password: String) async throws -> StoredAuth {
        var req = URLRequest(url: URL(string: "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=\(miranAPIKey)")!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["email": email, "password": password, "returnSecureToken": true])
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
              let j = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let idt = j["idToken"] as? String,
              let rt = j["refreshToken"] as? String,
              let exp = (j["expiresIn"] as? String).flatMap(TimeInterval.init) else {
            throw NSError(domain: "miran", code: 1, userInfo: [NSLocalizedDescriptionKey: "الإيميل أو كلمة المرور غير صحيحة"])
        }
        let a = StoredAuth(idToken: idt, refreshToken: rt, exp: Date().timeIntervalSince1970 + exp)
        AuthStore.save(a)
        return a
    }

    static func refresh(_ a: StoredAuth) async throws -> StoredAuth {
        var req = URLRequest(url: URL(string: "https://securetoken.googleapis.com/v1/token?key=\(miranAPIKey)")!)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = "grant_type=refresh_token&refresh_token=\(a.refreshToken)".data(using: .utf8)
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
              let j = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let idt = j["id_token"] as? String,
              let rt = j["refresh_token"] as? String,
              let exp = (j["expires_in"] as? String).flatMap(TimeInterval.init) else {
            throw NSError(domain: "miran", code: 2, userInfo: [NSLocalizedDescriptionKey: "انتهت الجلسة"])
        }
        let n = StoredAuth(idToken: idt, refreshToken: rt, exp: Date().timeIntervalSince1970 + exp)
        AuthStore.save(n)
        return n
    }

    static func updatePassword(idToken: String, newPassword: String) async throws -> StoredAuth {
        var req = URLRequest(url: URL(string: "https://identitytoolkit.googleapis.com/v1/accounts:update?key=\(miranAPIKey)")!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["idToken": idToken, "password": newPassword, "returnSecureToken": true])
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
              let j = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let idt = j["idToken"] as? String,
              let rt = j["refreshToken"] as? String else {
            let msg = ((try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"] as? [String: Any])?["message"] as? String ?? ""
            if msg.contains("WEAK_PASSWORD") { throw NSError(domain: "miran", code: 4, userInfo: [NSLocalizedDescriptionKey: "كلمة المرور الجديدة ضعيفة (٦ أحرف على الأقل)"]) }
            throw NSError(domain: "miran", code: 3, userInfo: [NSLocalizedDescriptionKey: "تعذر تغيير كلمة المرور، حاول مرة أخرى"])
        }
        let exp = (j["expiresIn"] as? String).flatMap(TimeInterval.init) ?? 3600
        let a = StoredAuth(idToken: idt, refreshToken: rt, exp: Date().timeIntervalSince1970 + exp)
        AuthStore.save(a)
        return a
    }

    static func emailFor(idToken: String) async -> String? {
        var req = URLRequest(url: URL(string: "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=\(miranAPIKey)")!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["idToken": idToken])
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
              (resp as? HTTPURLResponse)?.statusCode == 200,
              let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let users = j["users"] as? [[String: Any]],
              let email = users.first?["email"] as? String else { return nil }
        return email
    }

    static func validAuth() async -> StoredAuth? {
        guard var a = AuthStore.load() else { return nil }
        if Date().timeIntervalSince1970 > a.exp - 60 {
            guard let n = try? await refresh(a) else { return nil }
            a = n
        }
        return a
    }
}

// MARK: - Push token registration into Firestore (same collection the web panel uses)
enum PushRegistrar {
    static func register(fcmToken: String) async {
        guard let auth = await AuthAPI.validAuth() else { return }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        let docId = fcmToken.addingPercentEncoding(withAllowedCharacters: allowed) ?? fcmToken
        let url = URL(string: "https://firestore.googleapis.com/v1/projects/\(miranProject)/databases/(default)/documents/miran_push_tokens/\(docId)")!
        var req = URLRequest(url: url)
        req.httpMethod = "PATCH"
        req.setValue("Bearer \(auth.idToken)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = ["fields": [
            "ua": ["stringValue": "miran-admin-ios"],
            "at": ["stringValue": ISO8601DateFormatter().string(from: Date())]
        ]]
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        _ = try? await URLSession.shared.data(for: req)
    }
}

// MARK: - App delegate (push)
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate, MessagingDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        FirebaseApp.configure()
        UNUserNotificationCenter.current().delegate = self
        Messaging.messaging().delegate = self
        // No registerForRemoteNotifications here: APNs registration happens
        // only after the user enables notifications from the in-app card.
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Messaging.messaging().apnsToken = deviceToken
    }

    func applicationDidBecomeActive(_ application: UIApplication) {
        // Self-heal: if permission was granted (in-app card or iOS Settings)
        // make sure APNs registration is alive so FCM can mint a token; the
        // messaging delegate then writes it to miran_push_tokens. This is a
        // no-op-cost call when registration is already current.
        UNUserNotificationCenter.current().getNotificationSettings { s in
            guard s.authorizationStatus == .authorized
                    || s.authorizationStatus == .provisional
                    || s.authorizationStatus == .ephemeral else { return }
            DispatchQueue.main.async { application.registerForRemoteNotifications() }
        }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {}

    func messaging(_ messaging: Messaging, didReceiveRegistrationToken fcmToken: String?) {
        guard let t = fcmToken else { return }
        // Never register a token unless the user granted permission.
        UNUserNotificationCenter.current().getNotificationSettings { s in
            guard s.authorizationStatus == .authorized
                    || s.authorizationStatus == .provisional
                    || s.authorizationStatus == .ephemeral else { return }
            Task { await PushRegistrar.register(fcmToken: t) }
        }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound, .badge]
    }
}

// MARK: - App
@main
struct MiranAdminApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var phase: Phase = .splash

    enum Phase { case splash, login, gate, web }

    var body: some Scene {
        WindowGroup {
            Group {
                switch phase {
                case .splash:
                    SplashView()
                        .onAppear {
                            // Permission is requested only from the
                            // notifications card on the login screen, never
                            // automatically at launch.
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                                phase = AuthStore.load() != nil ? .gate : .login
                            }
                        }
                case .login:
                    LoginView {
                        withAnimation { phase = .web }
                    }
                case .gate:
                    GateView {
                        withAnimation { phase = .web }
                    } skip: {
                        AuthStore.clear()
                        AuthStore.clearWebSession()
                        withAnimation { phase = .login }
                    }
                case .web:
                    WebScreen {
                        AuthStore.clear()
                        AuthStore.clearWebSession()
                        withAnimation { phase = .login }
                    }
                }
            }
            .preferredColorScheme(.light)
        }
    }
}

// MARK: - Password change card (Firebase Auth accounts:update)
struct PasswordChangeCard: View {
    @State private var cur = ""
    @State private var new1 = ""
    @State private var new2 = ""
    @State private var busy = false
    @State private var msg: String? = nil
    @State private var ok = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("تغيير كلمة المرور").font(.headline).foregroundColor(brand)
            SecureField("كلمة المرور الحالية", text: $cur)
                .textContentType(.password)
            SecureField("كلمة المرور الجديدة", text: $new1)
                .textContentType(.newPassword)
            SecureField("تأكيد كلمة المرور الجديدة", text: $new2)
                .textContentType(.newPassword)
            if let m = msg {
                Text(m).font(.footnote).foregroundColor(ok ? .green : .red)
            }
            Button {
                Task { await change() }
            } label: {
                ZStack {
                    RoundedRectangle(cornerRadius: 12).fill(brand)
                    if busy { ProgressView().tint(.white) }
                    else { Text("حفظ كلمة المرور").foregroundColor(.white).fontWeight(.semibold) }
                }
                .frame(height: 44)
            }
            .disabled(busy || cur.isEmpty || new1.count < 6 || new1 != new2)
        }
        .textFieldStyle(.roundedBorder)
    }

    private func change() async {
        busy = true; msg = nil; ok = false
        defer { busy = false }
        guard let auth = await AuthAPI.validAuth() else { msg = "انتهت الجلسة، سجل الدخول من جديد"; return }
        guard let email = await AuthAPI.emailFor(idToken: auth.idToken) else { msg = "تعذر التحقق من الحساب"; return }
        do {
            let fresh = try await AuthAPI.signIn(email: email, password: cur)
            _ = try await AuthAPI.updatePassword(idToken: fresh.idToken, newPassword: new1)
            ok = true; msg = "تم تغيير كلمة المرور ✓"
            cur = ""; new1 = ""; new2 = ""
        } catch {
            msg = error.localizedDescription
        }
    }
}

// MARK: - Splash
struct SplashView: View {
    var body: some View {
        ZStack {
            cream.ignoresSafeArea()
            VStack(spacing: 16) {
                Image("LaunchIcon")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 120, height: 120)
                    .clipShape(RoundedRectangle(cornerRadius: 26, style: .continuous))
                Text("لوحة ميران")
                    .font(.title2).fontWeight(.bold)
                    .foregroundColor(brand)
            }
        }
    }
}


// MARK: - Notifications card (status + enable/settings)
struct NotificationsCard: View {
    @State private var status: UNAuthorizationStatus = .notDetermined

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Image(systemName: status == .authorized || status == .provisional ? "bell.fill" : "bell.slash")
                    .foregroundColor(status == .authorized || status == .provisional ? .green : .orange)
                Text(statusText)
                    .font(.footnote).foregroundColor(.secondary)
                Spacer()
                if status != .authorized && status != .provisional {
                    Button("تفعيل") { enable() }
                        .font(.footnote).fontWeight(.semibold)
                        .padding(.horizontal, 14).padding(.vertical, 6)
                        .background(brand).foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
        }
        .padding(12)
        .background(Color.white)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .onAppear { refresh() }
    }

    private var statusText: String {
        switch status {
        case .authorized, .provisional: return "الإشعارات مفعّلة - هيوصلك تنبيه مع كل طلب جديد"
        case .denied: return "الإشعارات متوقفة - فعّلها من إعدادات الآيفون"
        default: return "فعّل الإشعارات عشان يوصلك تنبيه بكل طلب جديد"
        }
    }

    private func refresh() {
        UNUserNotificationCenter.current().getNotificationSettings { s in
            DispatchQueue.main.async { status = s.authorizationStatus }
        }
    }

    private func enable() {
        if status == .denied {
            if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
            return
        }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            DispatchQueue.main.async {
                UIApplication.shared.registerForRemoteNotifications()
                refresh()
                if granted, let t = Messaging.messaging().fcmToken {
                    Task { await PushRegistrar.register(fcmToken: t) }
                }
            }
        }
    }
}

// MARK: - Password reset (same REST flow as the web panel)
enum ResetAPI {
    static func send(email: String) async throws {
        struct Req: Encodable { let requestType = "PASSWORD_RESET"; let email: String }
        var req = URLRequest(url: URL(string: "https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=\(miranAPIKey)")!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(Req(email: email))
        let (data, resp) = try await URLSession.shared.data(for: req)
        if (resp as? HTTPURLResponse)?.statusCode != 200 {
            let msg = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            throw NSError(domain: "reset", code: 1, userInfo: [NSLocalizedDescriptionKey: (msg?["error"] as? [String: Any])?["message"] as? String ?? "تعذر الإرسال"])
        }
    }
}

// MARK: - Native login
struct LoginView: View {
    var onSuccess: () -> Void
    @State private var email = ""
    @State private var password = ""
    @State private var busy = false
    @State private var error: String?
    @State private var resetMsg: String?

    var body: some View {
        ZStack {
            cream.ignoresSafeArea()
            VStack(spacing: 18) {
                Image("LaunchIcon")
                    .resizable().scaledToFit()
                    .frame(width: 84, height: 84)
                    .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                Text("لوحة تحكم ميران")
                    .font(.title3).fontWeight(.bold).foregroundColor(brand)
                Text("سجّل الدخول لمتابعة الطلبات")
                    .font(.subheadline).foregroundColor(.secondary)

                TextField("الإيميل", text: $email)
                    .keyboardType(.emailAddress)
                    .textContentType(.emailAddress)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                    .padding(12)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                SecureField("كلمة المرور", text: $password)
                    .textContentType(.password)
                    .padding(12)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                if let error {
                    Text(error).font(.footnote).foregroundColor(.red)
                }

                Button {
                    busy = true
                    error = nil
                    Task {
                        do {
                            _ = try await AuthAPI.signIn(email: email.trimmingCharacters(in: .whitespaces), password: password)
                            // register the current FCM token right after
                            // sign-in, but only when the user has granted
                            // notification permission
                            let settings = await UNUserNotificationCenter.current().notificationSettings()
                            if settings.authorizationStatus == .authorized
                                || settings.authorizationStatus == .provisional
                                || settings.authorizationStatus == .ephemeral {
                                if let t = Messaging.messaging().fcmToken {
                                    await PushRegistrar.register(fcmToken: t)
                                } else {
                                    // Permission granted (e.g. via Settings) but
                                    // APNs was never registered: start it; the
                                    // messaging delegate writes the token on arrival.
                                    await MainActor.run { UIApplication.shared.registerForRemoteNotifications() }
                                }
                            }
                            await MainActor.run { busy = false; onSuccess() }
                        } catch {
                            await MainActor.run { busy = false; self.error = error.localizedDescription }
                        }
                    }
                } label: {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12).fill(brand)
                        if busy { ProgressView().tint(.white) } else { Text("دخول").foregroundColor(.white).fontWeight(.semibold) }
                    }
                    .frame(height: 48)
                }
                .disabled(busy || email.isEmpty || password.isEmpty)

                Button("نسيت كلمة السر؟") {
                    resetMsg = nil
                    Task {
                        do {
                            try await ResetAPI.send(email: email.trimmingCharacters(in: .whitespaces))
                            await MainActor.run { resetMsg = "اتبعت لينك إعادة التعيين على الإيميل" }
                        } catch {
                            await MainActor.run { resetMsg = error.localizedDescription }
                        }
                    }
                }
                .font(.footnote).foregroundColor(.secondary)
                .disabled(email.isEmpty)
                if let resetMsg {
                    Text(resetMsg).font(.footnote).foregroundColor(.secondary)
                }

                NotificationsCard()
            }
            .padding(28)
        }
        .environment(\.layoutDirection, .rightToLeft)
    }
}

// MARK: - Face ID / passcode gate
struct GateView: View {
    var onUnlock: () -> Void
    var skip: () -> Void
    @State private var failed = false

    var body: some View {
        ZStack {
            cream.ignoresSafeArea()
            VStack(spacing: 20) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 54))
                    .foregroundColor(brand)
                Text("لوحة تحكم ميران مقفولة")
                    .font(.headline).foregroundColor(brand)
                Button("افتح بـ Face ID أو رمز الجهاز") { unlock() }
                    .padding(.horizontal, 20).padding(.vertical, 12)
                    .background(brand)
                    .foregroundColor(.white)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                if failed {
                    Button("تسجيل الدخول من جديد") { skip() }
                        .font(.footnote).foregroundColor(.secondary)
                }
                NotificationsCard()
                    .padding(.horizontal, 28)
            }
        }
        .onAppear { unlock() }
    }

    private func unlock() {
        let ctx = LAContext()
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { onUnlock(); return }
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "افتح لوحة تحكم ميران") { ok, _ in
            DispatchQueue.main.async {
                if ok { onUnlock() } else { failed = true }
            }
        }
    }
}

// MARK: - Web screen with pull-to-refresh + offline overlay
struct WebScreen: View {
    var onLogout: () -> Void = {}
    @State private var offline = false
    @State private var reloadToken = 0
    @State private var showNotif = false

    var body: some View {
        ZStack {
            WebView(auth: AuthStore.load(), offline: $offline, reloadToken: reloadToken)
                .ignoresSafeArea(edges: .bottom)
            VStack {
                Spacer()
                HStack {
                    Button { showNotif = true } label: {
                        Image(systemName: "gearshape.fill")
                            .font(.system(size: 18))
                            .foregroundColor(.white)
                            .frame(width: 46, height: 46)
                            .background(brand.opacity(0.92))
                            .clipShape(Circle())
                            .shadow(radius: 3)
                    }
                    .padding(.leading, 16).padding(.bottom, 84)
                    Spacer()
                }
            }
            if offline {
                ZStack {
                    cream.ignoresSafeArea()
                    VStack(spacing: 16) {
                        Image(systemName: "wifi.slash")
                            .font(.system(size: 44))
                            .foregroundColor(brand)
                        Text("لا يوجد اتصال بالإنترنت")
                            .font(.headline).foregroundColor(brand)
                        Button("حاول مرة أخرى") {
                            offline = false
                            reloadToken += 1
                        }
                        .padding(.horizontal, 20).padding(.vertical, 12)
                        .background(brand)
                        .foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                }
            }
        }
        .sheet(isPresented: $showNotif) {
            ScrollView {
            VStack(spacing: 16) {
                Text("الإعدادات").font(.headline).foregroundColor(brand)
                NotificationsCard()
                PasswordChangeCard()
                Button {
                    AuthStore.clear()
                    AuthStore.clearWebSession()
                    showNotif = false
                    onLogout()
                } label: {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12).stroke(Color.red, lineWidth: 1)
                        Text("تسجيل الخروج").foregroundColor(.red).fontWeight(.semibold)
                    }
                    .frame(height: 44)
                }
            }
            .padding(24)
            }
            .presentationDetents([.large])
            .environment(\.layoutDirection, .rightToLeft)
        }
        .environment(\.layoutDirection, .rightToLeft)
    }
}

struct WebView: UIViewRepresentable {
    let auth: StoredAuth?
    @Binding var offline: Bool
    let reloadToken: Int

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    private var seedScript: WKUserScript? {
        guard let a = auth else { return nil }
        // web panel shape: {"idToken":...,"refreshToken":...,"exp":<ms epoch>}
        let obj: [String: Any] = ["idToken": a.idToken, "refreshToken": a.refreshToken, "exp": Int(a.exp * 1000)]
        guard let data = try? JSONSerialization.data(withJSONObject: obj),
              let json = String(data: data, encoding: .utf8) else { return nil }
        let js = "try{if(!localStorage.getItem('miran_admin_auth'))localStorage.setItem('miran_admin_auth','\(json)');}catch(e){}"
        return WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: true)
    }

    func makeUIView(context: Context) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        cfg.allowsInlineMediaPlayback = true
        if let s = seedScript { cfg.userContentController.addUserScript(s) }
        let wv = WKWebView(frame: .zero, configuration: cfg)
        wv.navigationDelegate = context.coordinator
        wv.allowsBackForwardNavigationGestures = true
        let rc = UIRefreshControl()
        rc.addTarget(context.coordinator, action: #selector(Coordinator.onRefresh(_:)), for: .valueChanged)
        wv.scrollView.refreshControl = rc
        context.coordinator.webView = wv
        wv.load(URLRequest(url: adminURL, cachePolicy: .reloadIgnoringLocalCacheData))
        return wv
    }

    func updateUIView(_ wv: WKWebView, context: Context) {
        if context.coordinator.lastReloadToken != reloadToken {
            context.coordinator.lastReloadToken = reloadToken
            if reloadToken > 0 { wv.load(URLRequest(url: adminURL, cachePolicy: .reloadIgnoringLocalCacheData)) }
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        var parent: WebView
        weak var webView: WKWebView?
        var lastReloadToken = 0
        init(_ parent: WebView) { self.parent = parent }

        @objc func onRefresh(_ sender: UIRefreshControl) {
            webView?.reload()
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { sender.endRefreshing() }
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = navigationAction.request.url else { decisionHandler(.allow); return }
            let host = url.host ?? ""
            let ok = host.hasSuffix("miran-eg.net") || host.hasSuffix("googleapis.com") ||
                     host.hasSuffix("gstatic.com") || host.hasSuffix("firebaseapp.com") ||
                     host.hasSuffix("google.com") || host.hasSuffix("firebase.io")
            if ok || navigationAction.navigationType != .linkActivated {
                decisionHandler(.allow)
            } else {
                UIApplication.shared.open(url)
                decisionHandler(.cancel)
            }
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            parent.offline = true
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            parent.offline = true
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            parent.offline = false
        }
    }
}

