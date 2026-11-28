# MiranAdmin — iOS wrapper for the Miran admin panel

Adapted from kemi-twa. Everything Kemi-specific has been switched to Miran:
- Bundle id: com.miranhandmade.admin (display name لوحة ميران, app MiranAdmin)
- Firebase: project miran-handmade (apiKey inline in App.swift, same as the web config)
- Panel URL: https://miran-handmade.web.app/admin (WKWebView target)
- Brand: burgundy #6E2132, cream launch background #F6EEE7, icon from the Miran logo

To build (Kemi agent):
1. Create repo miran-admin under 5j7vzr2p9h-droid (private), push this tree as main.
2. Apple Developer (team 47ZJ349UB4): register App ID com.miranhandmade.admin with Push Notifications, create a distribution provisioning profile for it, base64 it into repo secret IOS_PROFILE_B64.
3. Put the profile's UUID into .github/workflows/ios.yml in place of MIRAN_PROFILE_UUID_PLACEHOLDER (cp destination filename).
4. Repo secrets, same values as kemi-twa: IOS_DIST_P12_B64, IOS_P12_PASSWORD, ASC_KEY_P8_B64 (plus the new IOS_PROFILE_B64).
5. Push -> workflow "iOS Build and TestFlight" builds, signs, exports and uploads via ASC key NS6G57887Z.
6. App Store / TestFlight submission is HELD until the user says go (do not submit for review).
