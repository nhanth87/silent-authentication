# Silent Auth UE SDK (Android)

**CAMARA Number Verification v2** on Android: the silent authorization request over a
requested cellular network, the TS.43 operator-token path for Wi-Fi, the
desktop → phone QR claim, and the older session-tuple poster below.

`et.restlink:ue-sdk-android` — device-side poster for the Silent Auth SAS
`POST /session-tuple` endpoint. Plain `java.net.HttpURLConnection`, zero
third-party runtime dependencies, Java 8 bytecode (Android minSdk 24).
Devices cannot observe the real CGNAT IP/port, so snapshots carry `ts` plus
an optional app-supplied MSISDN; nulls are omitted. No authentication logic.

## Build a bank login app, step by step

This guide builds the login of a bank app on Android with **Flutter** for the screens and this SDK
(Java) underneath, through a small Kotlin bridge. It covers Number Verification and SIM Swap, what
happens when the silent login fails (OTP), and how the phone confirms a sign-in on a computer (QR).
Every file below was compiled into an APK with Flutter 3 and the SDK jar. The backend calls were run
end to end against the packaged Restlink servers. A native app (Kotlin/Compose) uses the same
bridge class and calls it directly instead of through the channel.

```
 Flutter screen ──► bank backend ──► Restlink gateway (operator) ──► HLR/HSS
   │ 1 tap            /api/login/start   builds the authorization URL (PKCE, state)
   │ 2 SDK  ─────────────────────────►  /authorize over MOBILE DATA (the line is recognised)
   │ 3 code+state ──► /api/login/complete
   │                    ├─ /number-verification/v2/verify   true / false
   │                    └─ /sim-swap/v2/check                true / false
   │ 4 ◄── {"loginSuccess":true,"session":…} or {"loginSuccess":false,"next":"OTP"}
   └ 5 false ─► OTP screen      (computer sign-in: the phone scans the QR and confirms)
```

Who does what: the **app** shows the screen and runs `authorize()` over mobile data. The **bank
backend** keeps the PKCE verifier and state, makes every CAMARA call and decides. The **app never
receives a phone number, a CAMARA token or a verdict it could be tricked into trusting**: only the
bank's `loginSuccess` and session.

### Step 0: what you need

| | |
|---|---|
| Bank backend | the five endpoints of the [reference login backend](../bank-backend/README.md#reference-login-backend-used-by-the-android-ios-and-web-guides) |
| Gateway values | the operator's Restlink base URL and its `issuer` (discovery document); the app's tenant key for the QR claim |
| SDK | `ue-sdk-android-<version>.jar` (`mvn -f sdk/pom.xml package`), Java 8 bytecode, minSdk 24, no dependencies |
| Flutter packages | `http`, `flutter_secure_storage`, `mobile_scanner` (only for the QR scanner) |

### Step 1: design the login screen

One phone-number field and **one primary button**. The silent login runs only on a tap, never on
start-up, and the screen has four states:

| State | What the user sees | Buttons |
|---|---|---|
| idle | number field, "Sign in with my mobile number" (operator green `#078930`), the hint "Uses your mobile data for a moment. No SMS code needed." | sign in; "Signing in on a computer? Scan its QR code" |
| checking | spinner in the button, "Checking your mobile line…" (takes 1-3 s, at most 15 s) | all disabled |
| signed in | next screen (`/home`) | — |
| fallback | why, in plain words ("Turn on mobile data, or sign in with a code instead.") | "Send me a one-time code" |

`lib/login_screen.dart`:

```dart
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'bank_api.dart';
import 'qr_screens.dart';
import 'silent_auth.dart';

enum _Phase { idle, working, done, otp }

class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key, required this.api});

  final BankApi api;

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _phone = TextEditingController(text: '+2519');
  final _storage = const FlutterSecureStorage();
  _Phase _phase = _Phase.idle;
  String _message = '';

  bool get _validPhone => RegExp(r'^\+[1-9][0-9]{7,14}$').hasMatch(_phone.text.trim());

  Future<void> _signIn() async {
    setState(() { _phase = _Phase.working; _message = 'Checking your mobile line…'; });
    final phone = _phone.text.trim();
    String? loginId;
    try {
      final start = await widget.api.start(phone);                       // 1. bank backend: PKCE, state
      loginId = start.loginId;
      final r = await SilentAuth.authorize(start.authorizeUrl);          // 2. SDK: over mobile data
      final outcome = await widget.api.complete(loginId, r.code, r.state); // 3. bank: verify + SIM swap
      await _show(outcome);
    } on PlatformException catch (e) {                                   // the SDK could not prove the line
      if (loginId != null) await widget.api.failed(loginId, e.code);
      _fallBack(e.code == 'cellular_unavailable'
          ? 'Turn on mobile data, or sign in with a code instead.'
          : 'We could not confirm your mobile line.');
    } catch (_) {                                                        // bank backend unreachable
      _fallBack('Silent sign-in is unavailable right now.');
    }
  }

  Future<void> _show(LoginAnswer a) async {
    if (a.loginSuccess) {                                                // 4. bank said true
      await _storage.write(key: 'bank_session', value: a.session);
      if (!mounted) return;
      setState(() { _phase = _Phase.done; _message = 'Signed in.'; });
      Navigator.of(context).pushReplacementNamed('/home');
      return;
    }
    _fallBack(a.reason == 'SIM_SWAPPED'                                  // bank said false
        ? 'Your SIM card changed recently. Confirm with a one-time code.'
        : 'We could not confirm your mobile line.');
  }

  void _fallBack(String why) {
    if (!mounted) return;
    setState(() { _phase = _Phase.otp; _message = why; });
  }

  @override
  Widget build(BuildContext context) {
    final busy = _phase == _Phase.working;
    return Scaffold(
      appBar: AppBar(title: const Text('Sign in')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _phone,
              enabled: !busy,
              keyboardType: TextInputType.phone,
              decoration: const InputDecoration(
                labelText: 'Mobile number', hintText: '+251911111111', border: OutlineInputBorder()),
              onChanged: (_) => setState(() {}),
            ),
            const SizedBox(height: 16),
            FilledButton.icon(                                            // the silent sign-in button
              icon: busy
                  ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.sim_card_outlined),
              label: Text(busy ? 'Checking…' : 'Sign in with my mobile number'),
              style: FilledButton.styleFrom(
                  minimumSize: const Size.fromHeight(52), backgroundColor: const Color(0xFF078930)),
              onPressed: busy || !_validPhone ? null : _signIn,
            ),
            const SizedBox(height: 8),
            const Text('Uses your mobile data for a moment. No SMS code needed.',
                textAlign: TextAlign.center, style: TextStyle(fontSize: 12)),
            if (_message.isNotEmpty) ...[
              const SizedBox(height: 16),
              Text(_message, textAlign: TextAlign.center),
            ],
            if (_phase == _Phase.otp) ...[
              const SizedBox(height: 12),
              OutlinedButton(
                onPressed: () => Navigator.of(context).pushNamed('/otp', arguments: _phone.text.trim()),
                child: const Text('Send me a one-time code'),
              ),
            ],
            const Spacer(),
            TextButton.icon(                                              // phone confirms a desktop login
              icon: const Icon(Icons.qr_code_scanner),
              label: const Text('Signing in on a computer? Scan its QR code'),
              onPressed: busy
                  ? null
                  : () => Navigator.of(context).push(MaterialPageRoute(builder: (_) => const QrScanScreen())),
            ),
          ],
        ),
      ),
    );
  }
}
```

The QR confirmation screen (used in step 5) asks before anything is sent. `lib/qr_screens.dart`:

```dart
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import 'silent_auth.dart';

/// Scans the QR code a desktop shows, then asks "was this you?" before claiming.
class QrScanScreen extends StatefulWidget {
  const QrScanScreen({super.key});

  @override
  State<QrScanScreen> createState() => _QrScanScreenState();
}

class _QrScanScreenState extends State<QrScanScreen> {
  bool _handled = false;

  Future<void> _onDetect(BarcodeCapture capture) async {
    final text = capture.barcodes.isEmpty ? null : capture.barcodes.first.rawValue;
    if (_handled || text == null || !text.startsWith('silentauth://qr-session/')) return;
    _handled = true;
    try {
      final started = await SilentAuth.qrInitiation(text);   // where/when the sign-in started
      if (!mounted) return;
      await Navigator.of(context).pushReplacement(
          MaterialPageRoute(builder: (_) => QrConfirmScreen(started: started)));
    } on PlatformException catch (e) {
      if (!mounted) return;
      _handled = false;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text(e.code == 'no_such_session'
              ? 'This code has expired. Refresh it on your computer.'
              : 'This QR code cannot be used.')));
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Scan the code on your computer')),
        body: MobileScanner(onDetect: _onDetect),
      );
}

class QrConfirmScreen extends StatefulWidget {
  const QrConfirmScreen({super.key, required this.started});

  final QrInitiation started;

  @override
  State<QrConfirmScreen> createState() => _QrConfirmScreenState();
}

class _QrConfirmScreenState extends State<QrConfirmScreen> {
  final _code = TextEditingController();
  bool _busy = false;
  String? _result;

  String get _where {
    final s = widget.started;
    final parts = <String>[
      if (s.device != null) 'on ${s.device}',
      if (s.location != null) 'near ${s.location}',
      'at ${s.createdAt}',
    ];
    return parts.join(' ');
  }

  Future<void> _confirm() async {
    setState(() => _busy = true);
    try {
      final r = await SilentAuth.qrClaim(widget.started.sessionId,
          widget.started.bindingCodeRequired ? _code.text.trim() : null);
      setState(() => _result = r.approved
          ? 'Done. Go back to your computer: you are signed in there.'
          : 'Not confirmed (${r.reason ?? 'unknown'}). Start again on your computer.');
    } on PlatformException catch (e) {
      setState(() => _result = e.code == 'cellular_unavailable'
          ? 'Turn on mobile data and scan again.'
          : 'Not confirmed. Start again on your computer.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final needsCode = widget.started.bindingCodeRequired;
    return Scaffold(
      appBar: AppBar(title: const Text('Sign in on a computer')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: _result != null
            ? Center(child: Text(_result!, textAlign: TextAlign.center))
            : Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                Text('Someone is signing in to your bank account $_where.',
                    style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 8),
                const Text('Only continue if this is you, on a computer in front of you.'),
                if (needsCode) ...[
                  const SizedBox(height: 16),
                  TextField(
                    controller: _code,
                    maxLength: 2,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(
                        labelText: 'Two-digit code shown on the computer', border: OutlineInputBorder()),
                    onChanged: (_) => setState(() {}),
                  ),
                ],
                const SizedBox(height: 16),
                FilledButton(
                  onPressed: _busy || (needsCode && !RegExp(r'^[0-9]{2}$').hasMatch(_code.text))
                      ? null
                      : _confirm,
                  child: Text(_busy ? 'Confirming…' : 'Yes, it is me'),
                ),
                TextButton(
                  onPressed: _busy ? null : () => Navigator.of(context).pop(),
                  child: const Text('No, it was not me'),
                ),
              ]),
      ),
    );
  }
}
```

`lib/main.dart` wires the routes; `/otp` is the bank's existing OTP screen:

```dart
import 'package:flutter/material.dart';

import 'bank_api.dart';
import 'login_screen.dart';

const bankBackend = String.fromEnvironment('BANK_BACKEND', defaultValue: 'https://api.bank.example.et');

void main() => runApp(const BankApp());

class BankApp extends StatelessWidget {
  const BankApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'Bank',
        theme: ThemeData(colorSchemeSeed: const Color(0xFF078930), useMaterial3: true),
        routes: {
          '/': (_) => LoginScreen(api: BankApi(bankBackend)),
          '/home': (_) => const Scaffold(body: Center(child: Text('Welcome'))),
          '/otp': (_) => const Scaffold(body: Center(child: Text('Your existing OTP screen'))),
        },
      );
}
```

### Step 2: connect the screen to the SDK

**2a. Add the SDK and the permissions.** Copy the jar to `android/app/libs/` and declare it with the
gateway values in `android/app/build.gradle.kts`:

```kotlin
android {
    defaultConfig {
        // Restlink gateway of the operator, and the app's own tenant key for the QR claim.
        buildConfigField("String", "SAS_BASE_URL", "\"https://sas.example.et\"")
        buildConfigField("String", "SAS_ISSUER", "\"https://sas.example.et\"")
        buildConfigField("String", "SAS_APP_KEY", "\"replace-with-the-app-tenant-key\"")
    }
    buildFeatures { buildConfig = true }
}
dependencies {
    implementation(files("libs/ue-sdk-android-0.1.0-SNAPSHOT.jar"))
}
```

`android/app/src/main/AndroidManifest.xml`: the permissions, and `mcc|mnc` in `configChanges`.
Bringing mobile data up changes the configuration, and Android would otherwise recreate the Activity
in the middle of the login (it then runs twice or loses its result):

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<uses-permission android:name="android.permission.CHANGE_NETWORK_STATE" />
<uses-permission android:name="android.permission.CAMERA" />   <!-- QR scanner only -->
<!-- optional: READ_PHONE_STATE lets the SDK report LTE / 5G instead of a conservative 2G/3G -->

<activity android:name=".MainActivity"
    android:configChanges="mcc|mnc|orientation|keyboardHidden|keyboard|screenSize|smallestScreenSize|locale|layoutDirection|fontScale|screenLayout|density|uiMode"
    … >
```

**2b. Which SDK call does what.**

| Product | Device call | Where |
|---|---|---|
| Number Verification (network-based, v1) | `NumberVerification.authorize(url)` → `code`, `state` | bridge method `authorize` |
| SIM Swap | **none on the phone**: the bank backend asks with a 2-legged token and the verified number | backend `simSwapCheck` |
| Confirm a computer sign-in (QR) | `QrSessionClient.parsePayload`, `initiation(...)`, `claim(..., bindingCode)` | bridge methods `qrInitiation`, `qrClaim` |
| SIM-based (v2, Wi-Fi) | Digital Credentials API → SD-JWT to the backend | [SIM-based on Android](#sim-based-on-android-digital-credentials-api) |

**2c. The Kotlin bridge.** Blocking SDK calls run on a background executor, and the answer goes back
to Dart on the main thread. The SDK's error code becomes the `PlatformException.code`.
`android/app/src/main/kotlin/…/SilentAuthBridge.kt`:

```kotlin
package et.restlink.sample.bank_login

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import android.telephony.TelephonyManager
import et.restlink.uesdk.android.AccessTech
import et.restlink.uesdk.android.AuthorizationException
import et.restlink.uesdk.android.CellularBearer
import et.restlink.uesdk.android.CellularRequirement
import et.restlink.uesdk.android.CellularUnavailableException
import et.restlink.uesdk.android.Connector
import et.restlink.uesdk.android.NumberVerification
import et.restlink.uesdk.android.QrSessionClient
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Flutter → Restlink Android SDK. Every SDK call is blocking network I/O: it runs on [io],
 * never on the main thread, and the answer is posted back to the main thread.
 * Error codes sent to Dart are the SDK's codes; nothing sensitive is logged or returned.
 */
class SilentAuthBridge(
    private val context: Context,
    private val sasBaseUrl: String,
    sasIssuer: String,
    private val tenantKey: String?,
) : MethodChannel.MethodCallHandler {

    private val io = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    private val nv: NumberVerification = NumberVerification.builder(context)
        .requirement(CellularRequirement.CELLULAR)     // CELLULAR_4G_PLUS to refuse 2G/3G
        .expectedIssuer(sasIssuer)                     // RFC 9207: the callback must come from it
        .build()

    private val qr = QrSessionClient()

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            // Number Verification (and SIM Swap: same device step, the bank decides the scope).
            "authorize" -> answer(result) {
                val r = nv.authorize(call.argument<String>("url")!!)
                mapOf("code" to r.code(), "state" to r.state())
            }
            "qrInitiation" -> answer(result) {
                val id = QrSessionClient.parsePayload(call.argument<String>("scanned"))
                val s = qr.initiation(sasBaseUrl, id, tenantKey, Connector.DEFAULT)
                mapOf(
                    "sessionId" to s.sessionId, "createdAt" to s.createdAt,
                    "expiresInSeconds" to s.expiresInSeconds.toInt(),
                    "bindingCodeRequired" to s.bindingCodeRequired,
                    "device" to s.initiatorDevice, "location" to s.initiatorLocation,
                )
            }
            "qrClaim" -> answer(result) {
                val id = call.argument<String>("sessionId")!!
                val code = call.argument<String?>("bindingCode")
                withCellular { bearer ->
                    val c = qr.claim(sasBaseUrl, id, bearer, CellularRequirement.CELLULAR,
                        null, null, tenantKey, code)
                    mapOf("approved" to c.approved(), "reason" to c.fallbackReason)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun answer(result: MethodChannel.Result, work: () -> Any?) {
        io.execute {
            try {
                val value = work()
                main.post { result.success(value) }
            } catch (e: Exception) {
                val code = when (e) {
                    is CellularUnavailableException -> "cellular_unavailable"
                    is AuthorizationException -> e.error()        // access_denied, invalid_state, …
                    is QrSessionClient.NoSuchSessionException -> "no_such_session"
                    is IllegalArgumentException -> "bad_request"  // a URL the backend built wrong
                    is IOException -> "network_error"
                    else -> "internal_error"
                }
                main.post { result.error(code, null, null) }
            }
        }
    }

    /**
     * The QR claim must leave over mobile data even when Wi-Fi is up: request the cellular
     * network, pin the claim to it, release it afterwards. NumberVerification.authorize() does
     * the same internally; the QR client takes the bearer from the app.
     */
    private fun <T> withCellular(work: (CellularBearer) -> T): T {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val ready = CountDownLatch(1)
        var network: Network? = null
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(n: Network) { network = n; ready.countDown() }
        }
        cm.requestNetwork(
            NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build(),
            callback,
        )
        try {
            ready.await(5, TimeUnit.SECONDS)
            // No cellular network came up: bind() looks once more and throws
            // CellularUnavailableException ("turn on mobile data") when there is none.
            val bearer = network?.let { CellularBearer.fromNetwork(it, radio()) }
                ?: CellularBearer.bind(context, CellularRequirement.CELLULAR)
            return bearer.use { work(it) }
        } finally {
            cm.unregisterNetworkCallback(callback)
        }
    }

    /** LTE / NR when READ_PHONE_STATE is granted; otherwise the conservative GS_2G3G. */
    private fun radio(): AccessTech = try {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        AccessTech.fromTelephonyNetworkType(tm.dataNetworkType)
    } catch (e: SecurityException) {
        AccessTech.GS_2G3G
    }
}
```

`MainActivity.kt` registers it with the **application** context, so it outlives an Activity:

```kotlin
package et.restlink.sample.bank_login

import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "et.restlink/silent_auth")
            .setMethodCallHandler(
                SilentAuthBridge(
                    applicationContext,                       // app scope: survives Activity recreation
                    sasBaseUrl = BuildConfig.SAS_BASE_URL,    // e.g. https://sas.example.et
                    sasIssuer = BuildConfig.SAS_ISSUER,       // the gateway's discovery "issuer"
                    tenantKey = BuildConfig.SAS_APP_KEY,      // the app's own tenant key (QR only)
                )
            )
    }
}
```

**2d. The Dart side of the channel.** `lib/silent_auth.dart`:

```dart
import 'package:flutter/services.dart';

/// Dart side of the bridge to the Restlink Android SDK (Kotlin: SilentAuthBridge.kt).
/// Every failure is a [PlatformException] whose `code` is the SDK's error code
/// (cellular_unavailable, access_denied, invalid_state, operator_token_not_accepted, ...).
class SilentAuth {
  static const _channel = MethodChannel('et.restlink/silent_auth');

  /// Runs the bank backend's authorization URL over mobile data and returns the
  /// code and state the SDK caught on the redirect. Never log them.
  static Future<({String code, String state})> authorize(String authorizeUrl) async {
    final r = await _channel.invokeMapMethod<String, String>('authorize', {'url': authorizeUrl});
    return (code: r!['code']!, state: r['state']!);
  }

  /// Reads where and when a desktop sign-in started, from the scanned QR text.
  static Future<QrInitiation> qrInitiation(String scanned) async {
    final r = await _channel.invokeMapMethod<String, Object?>('qrInitiation', {'scanned': scanned});
    return QrInitiation(
      sessionId: r!['sessionId'] as String,
      createdAt: r['createdAt'] as String,
      expiresInSeconds: r['expiresInSeconds'] as int,
      bindingCodeRequired: r['bindingCodeRequired'] as bool,
      device: r['device'] as String?,
      location: r['location'] as String?,
    );
  }

  /// Claims the desktop sign-in over mobile data with the two digits the user typed.
  /// Returns true only when the operator verified this phone's line.
  static Future<({bool approved, String? reason})> qrClaim(String sessionId, String? bindingCode) async {
    final r = await _channel.invokeMapMethod<String, Object?>(
        'qrClaim', {'sessionId': sessionId, 'bindingCode': bindingCode});
    return (approved: r!['approved'] == true, reason: r['reason'] as String?);
  }
}

class QrInitiation {
  QrInitiation({
    required this.sessionId,
    required this.createdAt,
    required this.expiresInSeconds,
    required this.bindingCodeRequired,
    this.device,
    this.location,
  });

  final String sessionId;
  final String createdAt;
  final int expiresInSeconds;
  final bool bindingCodeRequired;
  final String? device;
  final String? location;
}
```

### Step 3: connect to the bank backend, and where the result comes from

The SDK follows the gateway's redirects **over mobile data** until the redirect to the bank's
registered `redirect_uri`. It **catches** that redirect, never loads it, and checks its `state`. It
then returns the `code` and `state` it carried: that is the "callback". The app sends both to its
backend at once:

1. `POST /api/login/start {"phone":"+2519…"}` → `{loginId, authorizeUrl, state}` (the app ignores `state`:
   the SDK checks it). The backend built the URL
   (`nv.start`: PKCE S256, `state`, `nonce`, `prompt=none`) and kept the verifier.
2. `SilentAuth.authorize(authorizeUrl)` → `{code, state}` (bridge → `NumberVerification.authorize`).
3. `POST /api/login/complete {loginId, code, state}`. The backend runs, in this order:
   - `nv.complete(code, state)`: the state is taken once, the code is redeemed with the PKCE verifier
     and `private_key_jwt`.
   - `nv.verify(token, phone)` (Number Verification): **true** only if the operator says the line
     that made the request is the number typed.
   - `nv.clientCredentials(SCOPE_SIM_SWAP_CHECK)` + `nv.simSwapCheck(t, phone, 240)` (SIM Swap):
     **true** when the SIM changed in the last 240 hours.
   - Decision: `loginSuccess = verified && !swapped`.

The decision table and the full backend are in the
[reference login backend](../bank-backend/README.md#how-the-bank-decides-true-or-false).
`lib/bank_api.dart` is the app's whole contract with it:

```dart
import 'dart:convert';

import 'package:http/http.dart' as http;

/// The bank backend's answer: loginSuccess is the only thing the app acts on.
class LoginAnswer {
  LoginAnswer(this.loginSuccess, this.session, this.reason, this.next);

  final bool loginSuccess;  // true only when the bank issued a session
  final String? session;    // the bank's own session token (store it securely)
  final String? reason;     // why not: NUMBER_NOT_VERIFIED, SIM_SWAPPED, access_denied, …
  final String? next;       // what to offer instead: "OTP"

  factory LoginAnswer.fromJson(Map<String, dynamic> j) => LoginAnswer(
        j['loginSuccess'] == true,          // anything but a JSON true is false
        j['session'] as String?,
        j['reason'] as String?,
        j['next'] as String?,
      );
}

/// The app's calls to ITS OWN bank backend. The app never calls the operator's CAMARA APIs.
class BankApi {
  BankApi(this.baseUrl);

  final String baseUrl;   // e.g. https://api.bank.example.et

  /// POST /api/login/start → {loginId, authorizeUrl}
  Future<({String loginId, String authorizeUrl})> start(String phoneE164) async {
    final j = await _post('/api/login/start', {'phone': phoneE164});
    return (loginId: j['loginId'] as String, authorizeUrl: j['authorizeUrl'] as String);
  }

  /// POST /api/login/complete → {loginSuccess, session?, reason?, next?}
  Future<LoginAnswer> complete(String loginId, String code, String state) async =>
      LoginAnswer.fromJson(await _post('/api/login/complete',
          {'loginId': loginId, 'code': code, 'state': state}));

  /// POST /api/login/failed → {loginSuccess:false, reason, next}
  Future<LoginAnswer> failed(String loginId, String error) async =>
      LoginAnswer.fromJson(await _post('/api/login/failed', {'loginId': loginId, 'error': error}));

  Future<Map<String, dynamic>> _post(String path, Map<String, Object?> body) async {
    final r = await http
        .post(Uri.parse('$baseUrl$path'),
            headers: {'Content-Type': 'application/json'}, body: jsonEncode(body))
        .timeout(const Duration(seconds: 20));
    if (r.statusCode != 200) {
      throw http.ClientException('bank backend answered ${r.statusCode}');
    }
    return jsonDecode(r.body) as Map<String, dynamic>;
  }
}
```

### Step 4: the bank answers true or false, the app acts on it

| Backend answer | App does |
|---|---|
| `{"loginSuccess":true,"session":"…"}` | store the session (`flutter_secure_storage`), go to `/home` |
| `{"loginSuccess":false,"reason":"SIM_SWAPPED","next":"OTP"}` | "Your SIM card changed recently…" + OTP button |
| `{"loginSuccess":false,"reason":"NUMBER_NOT_VERIFIED","next":"OTP"}` | "We could not confirm your mobile line." + OTP button |
| HTTP error / timeout | treat as false |

That is `_show()` in `login_screen.dart` above. Only `loginSuccess == true` with a session logs the
user in; a missing field, a string `"true"` or an error is false.

### Step 5: when it fails, and the QR sign-in of a computer

**On the phone, a failure goes to OTP.** The bridge raises the SDK's code, and the app reports it with
`POST /api/login/failed` (the login id is spent) and shows the OTP button:

| `PlatformException.code` | Meaning | Text for the user |
|---|---|---|
| `cellular_unavailable` | mobile data off, no SIM, airplane mode | "Turn on mobile data, or sign in with a code instead." |
| `access_denied`, `login_required` | the operator did not recognise the line (Wi-Fi route, VPN, other SIM) | "We could not confirm your mobile line." |
| `invalid_state`, `invalid_issuer`, `invalid_response` | the redirect was not this login's answer | same; log it, it may be an attack |
| `network_error` | timeout within the 15 s budget | same |

A phone cannot scan its own screen, so QR is **not** a fallback for the phone's own login. QR is
how a **computer** signs in: the bank's web page shows a QR code and two digits (see the
[Web guide](../ue-web/README.md#build-a-bank-login-app-step-by-step)), and the user confirms on this
app:

```
 computer page             bank backend                 gateway                 this app
 POST /api/login/qr/start ─► nv.ciba(tel:) + POST /qr-session/v1 ─► {qrPayload, bindingCode "47"}
 shows QR + "47"                                                          scan (QrScanScreen)
                                                      ◄── GET …/initiation ── qrInitiation()
                                                                          "Someone is signing in on
                                                                           Chrome on Windows near
                                                                           Addis Ababa — is it you?"
                                                                          user types 47, "Yes"
                                                      ◄── POST …/claim over MOBILE DATA ── qrClaim()
                                                          verify FSM: is this line the number?
                                                                          "Done, go back to your computer"
 polls POST /api/login/qr/status ─► GET /qr-session/v1/{id} → RESOLVED, verified true
                            + SIM Swap check
 ◄── {"loginSuccess":true,"session":"…"}  → the computer is signed in
```

- `qrInitiation` → `QrSessionClient.initiation(...)`: where and when the sign-in started. Show it
  **before** anything is sent. "No, it was not me" means: do not claim.
- `qrClaim` → `QrSessionClient.claim(..., bindingCode)` over a cellular `Network` the bridge
  requests. `approved` is true only when the operator verified this phone's line. A wrong or
  missing code burns the session (`BINDING_CODE_MISMATCH`): start again on the computer.
- The answer of the claim is for the phone's own message only. **The computer is signed in only by
  the bank backend's poll** (`loginSuccess` true), never by anything the phone says.
- The QR client calls need the app's tenant key (`SAS_APP_KEY`). Give the mobile app its own tenant
  entry, so that it can be rotated without touching the bank's server key.

### Step 6: test it

1. Lab: package and start the Restlink servers (`docs/BUILD.md`), and run the reference backend
   against them. The flows above are what its end-to-end check covers.
2. On a phone with the operator's SIM: Wi-Fi on and mobile data on → silent login succeeds. Mobile
   data off → OTP. Another number typed → OTP. VPN on → OTP.
3. Rotate the phone and switch apps during the 1-3 s of "Checking…": one login, one result.
4. QR: open the bank's web login on a computer, scan, type the two digits, then "Yes" → the computer
   is signed in. A wrong code → the computer shows the failure; "No" → nothing is sent.
5. Production values: the real gateway base URL and issuer, the app tenant key, `expectedIssuer`
   set, and TLS everywhere (the lab switch `allowInsecureHttpForLab` stays off).

## CAMARA Number Verification v2 (reference)

The device half of NV v2: carry the bank backend's OIDC authorization request
(`prompt=none`, PKCE S256) over the **cellular** network and hand the code back.
The backend redeems it (`private_key_jwt` + the PKCE verifier only it holds) and
calls `POST /number-verification/v2/verify`. That answer is the verdict, never
anything on the device. Design, state machine and test evidence:
[`../../docs/design/camara-nv2-device-sdk.md`](../../docs/design/camara-nv2-device-sdk.md).

```java
// Worker thread: blocking network I/O.
NumberVerification nv = NumberVerification.builder(context)
        .requirement(CellularRequirement.CELLULAR)    // or CELLULAR_4G_PLUS
        .expectedIssuer("https://sas.example.et")     // optional: RFC 9207 iss check
        .build();
try {
    AuthorizationResult r = nv.authorize(authorizeUrlFromBackend);
    backend.sendCode(r.code(), r.state());            // send at once; never log or store it
} catch (CellularUnavailableException | AuthorizationException e) {
    // fallback: OTP / passkey. Never retry over Wi-Fi without a token.
}
```

What happens inside:

1. **Validate** the URL: https, `response_type=code`, PKCE `S256`, `prompt=none`,
   `state`, `scope`, `client_id`, absolute `redirect_uri`, no repeated parameter.
   A broken request throws `IllegalArgumentException` and nothing is sent.
2. **Bring cellular up** with `ConnectivityManager.requestNetwork(TRANSPORT_CELLULAR +
   NET_CAPABILITY_INTERNET)`. This works **while Wi-Fi is the default route**, unlike
   `getActiveNetworkForType(TYPE_MOBILE)`, which only reports a network that is already
   up. Wait 5 s. Every hop is opened with `Network.openConnection(URL)`, and the request
   is unregistered when the call ends. `bindProcessToNetwork` is never used.
3. **Follow redirects** on that same network (max 10) until the `redirect_uri`. The
   redirect is caught, never loaded. `state` is compared in constant time.
4. **No cellular** (or the network answered `access_denied`): if an
   `OperatorTokenSource` is set, append `login_hint=operatortoken:<token>` and send
   over the default route (SIM-based, GSMA TS.43). Otherwise throw
   `CellularUnavailableException`.

The TS.43 token itself needs carrier privileges on the SIM
(`TelephonyManager.getIccAuthentication`), which a bank app does not have. It comes
from what the operator provides, and the SDK does not mint it.
The token Android's Digital Credentials API returns is **not** this token: see
[SIM-based on Android](#sim-based-on-android-digital-credentials-api) below.

Permissions: `ACCESS_NETWORK_STATE`, `CHANGE_NETWORK_STATE` (both normal), and
`READ_PHONE_STATE` only if you want the radio generation (LTE/NR). Without it the
bearer reports a conservative `GS_2G3G`. Timeouts: 5 s connect / 5 s read per hop,
one retry on a transport error, 15 s total. OAuth errors are never retried.
Privacy: the SDK logs nothing, exception messages never contain the URL, the code,
a token or a number, and `AuthorizationResult.toString()` redacts the code.

Every failure of `authorize()` is an `IOException` (`CellularUnavailableException`,
`AuthorizationException`, a timeout, a transport error), and every one means
"fall back". Only a request the backend built wrong is an `IllegalArgumentException`.
A thread interrupt cancels the call.

On a dual-SIM phone, request the chosen subscription's network yourself and pass it
in: `.bearerSource((need, t) -> CellularBearer.fromNetwork(network, tech))`.

### Hardening of the authorization path (2026-12-10)

- **No downgrade.** `allowInsecureHttpForLab(true)` admits an `http` first URL and
  `http` → `http` hops only. Once a chain is on https, a hop to `http` is refused
  (`invalid_response`) and not loaded, even in the lab.
- **Request shape.** Userinfo and a fragment in the authorization URL or in
  `redirect_uri` are refused (`IllegalArgumentException`) before anything is sent; a
  redirect hop with userinfo is refused as `invalid_response`.
- **Callback matching.** The redirect is the callback when scheme and host (letter
  case ignored), effective port and path match `redirect_uri`: `https://bank/cb` and
  `https://bank:443/cb` are the same callback; another path, host or port is not.
- **Issuer.** `expectedIssuer(String)`: the callback, success and error, must carry
  `iss` equal to it (RFC 9207 §2.4, simple string comparison); missing or different is
  `AuthorizationException.INVALID_ISSUER` and the code is never returned. Pass the
  `issuer` of the gateway's discovery document. Not set: `iss` is ignored.
- **State on errors.** An error redirect without this request's `state` is
  `invalid_state`, not the server's error.
- **Clock.** Budgets run on `System.nanoTime()`; a wall-clock step (the network setting
  the time) neither ends nor stretches a call.
- **Token source and the budget.** `OperatorTokenSource.fetch()` runs on the calling
  thread and the SDK starts no thread, so it cannot be interrupted; when it returns
  after the budget, the call ends with a `SocketTimeoutException` and nothing is sent.
- **Operator token (deprecated).** `Builder.operatorTokens(…)` and
  `AuthorizeUrl.withOperatorToken(…)` are deprecated: the device-carried token puts a
  credential into a URL. Present it from the bank backend instead (CIBA `login_hint` or
  the JWT bearer grant, `sdk/bank-backend`). Behaviour is unchanged, except that a
  gateway answering that path with `invalid_request` is reported as
  `AuthorizationException.OPERATOR_TOKEN_NOT_ACCEPTED`: the path is closed, fall back.
- **One Location.** An answer with two different `Location` headers is refused
  (`invalid_response`).
- **Host allow-list.** `allowedRedirectHosts("sas.example.et", "auth.operator.et")`
  (no default): every redirect hop must go to a listed host (exact, letter case
  ignored), or the answer is refused and the hop not loaded. The callback is never
  loaded and need not be listed. Not set: any host, as before.
- **Cookies.** The SDK keeps none of its own; `HttpURLConnection` uses the app's
  process-wide `CookieHandler` if the app installed one (unchanged).

## SIM-based on Android (Digital Credentials API)

The standard Android path of CAMARA Number Verification r4.2 for a phone that is on
Wi-Fi: the OS, not the app, runs TS.43 against the operator's entitlement server and
returns an operator token the app cannot read. Sources (in `docs/research/literature`):
the CAMARA r4.2 companion guide *Operator Token Acquisition*, and Android Developers,
*Implement phone number verification*. Audit and open points:
[`../../docs/design/android-sdk-audit-2026-12.md`](../../docs/design/android-sdk-audit-2026-12.md).

```
 app      CarrierIds.active(context)                     carrier ids, no permission
 app  ──► backend ──► Aggregator  POST /openid4vp/credentials {scope, nonce, carrier_ids}
      ◄── credential object           or  {error, fallback_options}  ─► OTP, nothing shown
 app      DigitalCredentialRequest.fromAggregator(answer, nonce).requestJson()
 app  ──► CredentialManager.getCredential()              OS consent sheet, user picks the SIM
 app      DigitalCredentialResponse.sdJwt(credentialJson, aggregatorId)
 app  ──► backend ──► Aggregator /token   assertion with sub = "vp_token:<SD-JWT>"
          backend ──► POST /number-verification/v2/verify
```

What this jar gives you is the three pure-Java steps: the carrier ids, the request JSON
(checked: `format`, `id`, `vct_values`, `credential_authorization_jwt`; a fallback
answer is a typed result, never a request), and the strict extraction of
`data.vp_token[<aggregator-id>][0]`. The call to the OS needs `androidx.credentials`
and an `Activity`, so it is app code:

```kotlin
// build.gradle: androidx.credentials:credentials + credentials-play-services-auth
suspend fun simBasedToken(activity: Activity, backend: Backend): String? {
    val ids = CarrierIds.active(activity)                       // empty list: no SIM to offer
    val nonce = backend.newNonce()
    val request = try {
        DigitalCredentialRequest.fromAggregator(backend.credentialRequest(ids, nonce), nonce)
    } catch (e: DigitalCredentialException) { return null }     // unusable answer: OTP
    if (!request.eligible()) return null                        // carrier_not_supported: OTP
    return try {
        val option = GetDigitalCredentialOption(requestJson = request.requestJson())
        val result = CredentialManager.create(activity)
            .getCredential(activity, GetCredentialRequest(listOf(option)))
        val credential = result.credential as? DigitalCredential ?: return null
        DigitalCredentialResponse.sdJwt(credential.credentialJson, request.aggregatorId())
    } catch (e: GetCredentialCancellationException) { null }    // user said no: do not retry
    catch (e: GetCredentialException) { null }                  // OS / Play services error
    catch (e: DigitalCredentialException) { null }              // answer not usable: OTP
}
// then at once: backend.exchange(sdJwt)  - never log it, never store it
```

- **It is not silent.** Android shows a system consent sheet that the app cannot
  suppress or restyle; the user chooses the SIM or declines. Call it on a user action,
  from the foreground. The SIM the user picks may differ from the carrier ids sent
  before: routing follows the token, not the pre-check.
- **The SD-JWT goes to the backend, not into `OperatorTokenSource`.** That interface
  feeds `login_hint=operatortoken:<token>` on `/authorize`, which takes a bare TS.43
  token. The SD-JWT wraps the token encrypted to the Aggregator; only the Aggregator
  can open it, in exchange for the signed assertion the backend sends to `/token`.
  The Restlink gateway accepts `operatortoken:` and has no `vp_token:` grant today.
- **Prerequisites that are not code.** A Play-certified device with current Google Play
  services (Android 10 or later); an Aggregator whose certificate the operator has
  asked Google to whitelist, operator by operator; an operator entitlement server that
  Android Telephony can reach and that issues the temporary token. Without all three
  the OS returns nothing and the app takes OTP.
- `CarrierIds.active` reads operator ids only: no IMSI, no number, no runtime permission.

## Usage (session tuple, pre-v2)

```java
// OFF the main thread — this is blocking network I/O
// (NetworkOnMainThreadException otherwise). Use a worker/executor.
SessionTupleClient client = new SessionTupleClient(3000, 3000); // connect/read, ms

TupleSnapshot snapshot = TupleSnapshot.now("+251911111111"); // msisdn optional, app-supplied
int status = client.post(
        "https://sas.example.et",    // SAS base URL — https required (see below)
        snapshot,
        tenantApiKey);               // nullable X-Api-Key

if (status != 200) {
    // non-fatal for login: SAS falls back to OTP/TOTP path
}
```

Request produced:

```
POST /session-tuple
Content-Type: application/json
X-Api-Key: <key>
X-Sas-Access-Tech: LTE

{"ts":1724200000000,"msisdn":"+251911111111","accessTech":"LTE"}
```

`TupleSnapshot.now(...)` declares `UNKNOWN` (and omits the field); take a
`CellularBearer` and use `TupleSnapshot.cellularNow(...)` below to send a real
bearer with the tuple.

## Logging in over the mobile network (2G/3G/4G/5G)

CAMARA Number Verification by IP-match only works if the request that the SAS
sees left through a **cellular data bearer**: only the PGW/GGSN can attest
`IP → MSISDN`. On Wi-Fi the address belongs to a ISP/enterprise NAT and the SAS
must fall back — so this SDK pins its own call to the cellular `Network`,
declares the radio in the tuple, and **fails closed** when there is no cellular
data at all.

```kotlin
// 1) Ask the SDK for a cellular bearer. Throws CellularUnavailableException if
//    mobile data is off / no validated cellular network exists — that IS the
//    answer, take the OTP path instead of retrying over Wi-Fi.
val bearer = try {
    CellularBearer.bind(context, CellularRequirement.CELLULAR_4G_PLUS)
} catch (e: CellularUnavailableException) {
    return loginWithOtp(reason = e.message)   // never "just try Wi-Fi"
}

// 2) Collect + post the tuple ON that bearer, off the main thread.
executor.execute {
    val snapshot = TupleSnapshot.cellularNow(claimedMsisdn, bearer.accessTech())
    SessionTupleClient().post(sasBaseUrl, snapshot, apiKey, bearer)
    bearer.close()
}
```

`CellularBearer` opens each request with `Network.openConnection(URL)`, so
**only the SDK's call** is pinned. Deliberately *not* used:
`ConnectivityManager.bindProcessToNetwork()` — it is process-wide (it would drag
push, analytics and every other SDK onto mobile data), needs
`CHANGE_NETWORK_STATE`, and is easy to leak when the callback is never
unregistered.

### Pinning a specific SIM (dual-SIM) or an explicit request

`ConnectivityManager.NetworkCallback` is an abstract class, which a plain-Java
artifact compiled without `android.jar` cannot subclass. If you need
`requestNetwork()` (a chosen subscription, or a guaranteed bearer even while
Wi-Fi is the default route), do it in your app and hand the `Network` to us:

```kotlin
private val cm = context.getSystemService(ConnectivityManager::class.java)
private val callback = object : ConnectivityManager.NetworkCallback() {
    override fun onAvailable(network: Network) {
        // API 21+; runs on a binder thread.
        val bearer = CellularBearer.fromNetwork(network, AccessTech.LTE)
        // post the tuple / fire the /verify-triggering request with `bearer`
        bearer.close()
        cm.unregisterNetworkCallback(this)   // always release the request
    }
    override fun onLost(network: Network) { /* drop the bearer, fall back */ }
    override fun onUnavailable() { loginWithOtp("no cellular data") }
}

cm.requestNetwork(
    NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        // dual-SIM, API 33+: .setNetworkSpecifier(
        //     telephonyManager.createForSubscriptionId(subId).cellularIdentifier)
        .build(),
    callback)      // or the (callback, timeoutMs) overload — do not wait forever
```

### Permissions and radio facts

| Need | API | Permission | Notes |
|------|-----|-----------|-------|
| Choose / pin the cellular `Network` | 21+ | `ACCESS_NETWORK_STATE` | what `CellularBearer` uses |
| `bindProcessToNetwork()` | 23+ | `CHANGE_NETWORK_STATE` | process-wide, **avoid** |
| `TelephonyManager.getDataNetworkType()` | 29+ | `READ_PHONE_STATE` | gives `NETWORK_TYPE_*`; falls back to `getNetworkType()` |
| `createForSubscriptionId()` | 25+ | `READ_PHONE_STATE` | dual-SIM bearer choice |

`NETWORK_TYPE_IWLAN` (Wi-Fi calling) is mapped to **`WIFI`**, not cellular: the
packets leave over the Wi-Fi network, so the operator cannot bind their IP to
your MSISDN. If the radio cannot be read the SDK declares `GS_2G3G`
(conservative — MAP PSI still answers for LTE/NR subscribers) and never guesses
`LTE`/`NR`.

### Without a radio API: plain JVM (formerly `et.restlink:ue-sdk`)

The jar needs no Android class to load, so a device that runs a plain JVM (an
IoT gateway or a laptop with a cellular modem) uses the same SDK.
`SessionTupleCollector` reads the network interfaces instead of the radio and
classifies them with `AccessTech.fromInterfaceName` (`rmnet*`, `ccmapi*`,
`pdp_ip*` and `wwan*` are cellular, declared `GS_2G3G`; `wlan*` and `en*` are
`WIFI`; tunnels and loopback are `UNKNOWN`):

```java
TupleSnapshot t = new SessionTupleCollector().collectCellular(CellularRequirement.CELLULAR);
// a cellular interface address wins over Wi-Fi; Wi-Fi only → CellularUnavailableException
```

A JVM cannot pin a socket to the modem, so the SAS call still leaves over the
default route; give `SessionTupleClient` a `Connector` that binds to the modem
when the host routes by source address.

## Build / test


```bash
JAVA_HOME=$HOME/.local/share/mise/installs/java/zulu-25 mvn clean test
```

`src/stubs/java/android/net/` holds **compile-only** signature stubs of the three
framework classes `requestNetwork()` needs (`NetworkCallback` must be subclassed, and
reflection cannot do that without `android.jar`). The jar excludes `android/**`, and
on a device the framework classes are used. Do not add a method to a stub that the
framework does not have.

## Notes

- **minSdk 24** — `HttpURLConnection` + UTF-8 string APIs used here are all
  available on API 24; the artifact compiles with `-release 8`.
- **Call off the main thread** always.
- **Run `authorize()` outside the Activity's lifecycle** (a ViewModel, or an application-scoped
  executor) and deliver the result to whatever screen is current. Bringing the mobile network
  up changes the device configuration (`mcc`/`mnc`): Android can destroy and recreate the
  Activity in the middle of a login. An Activity-bound login is then either started twice or
  its result is dropped. The demo app hit both (seen on the emulator, 2026-12-09) until it
  declared `android:configChanges="mcc|mnc|…"` and started the automatic login only on first
  creation.
- Send `X-Api-Key` when SAS enforces keys; an enforced endpoint rejects with
  `401 UNAUTHENTICATED`.
- Privacy: the SDK never reads subscriber identifiers; pass `msisdn` only if
  your app owns it, and keep it off any UI per project privacy rule.


## Desktop → phone QR hand-off (CAMARA NV v2)

A desktop login has no SIM, so the IP-match path cannot help the person sitting
at it. The bank renders a QR code; the phone scans it and claims the session.

```java
// OFF the main thread — blocking I/O. There is deliberately no executor here:
// the hosting app owns its threading.
QrSessionClient qr = new QrSessionClient();
String sessionId = QrSessionClient.parsePayload(scanned);   // refuses anything not a UUID

QrSessionClient.ClaimResult verdict = qr.claim(
        "https://sas.example.et",
        sessionId,
        cellularBearer,                // binds the socket to the cellular Network
        CellularRequirement.CELLULAR,  // fails closed before the round trip
        null,                          // msisdn, discovery variant
        null,                          // operatorToken, Wi-Fi variant
        apiKeyNullable);

if (!verdict.approved()) {
    // fallbackReason is set — fall back to OTP / passkey / push
}
```

The bearer is the point: `Network.openConnection(URL)` pins **only** the returned
connection to the cellular network, which is what makes the source IP
attestable. A browser and a desktop cannot do this at all — that asymmetry is why
the hand-off exists. A phone on Wi-Fi either carries a TS.43 temporary token or
must fall back to OTP.

Design and verification: `docs/design/camara-qr-handoff.md`.

### Before the claim: "was this you?" (2026-12-10)

A QR code can be relayed: an attacker opens the session on their own desktop
and gets the victim to scan it (RFC 10027 §4). Two checks close most of that
gap, and both need the app:

```java
// 1) Read where and when the sign-in started. No API key: the id is enough.
QrSessionClient.Initiation started;
try {
    started = qr.initiation("https://sas.example.et", sessionId, Connector.DEFAULT);
} catch (QrSessionClient.NoSuchSessionException gone) {
    return showExpired();          // unknown, expired or already claimed: do not claim
}                                  // any other IOException: do not claim either

// 2) Ask the user, as plain text (never as HTML):
//    "Sign-in to <your service> on <started.initiatorDevice>
//     near <started.initiatorLocation> at <started.createdAt> — was this you?"
//    "No" means: do not claim. Offer "report this" instead.
if (!userConfirmed) return;

// 3) When the desktop shows a two-digit code, the user types it here.
String typed = started.bindingCodeRequired ? askForTheTwoDigits() : null;
QrSessionClient.ClaimResult verdict = qr.claim("https://sas.example.et", sessionId,
        cellularBearer, CellularRequirement.CELLULAR, null, null, apiKeyNullable, typed);
```

- `initiation` reads only a 200 answer about this very session, as strict JSON
  (no member twice); `createdAt` must be RFC 3339, `expiresInSeconds` a whole
  number, `bindingCodeRequired` a boolean; `initiatorDevice` /
  `initiatorLocation` are null or 1-64 characters with no control,
  line-separator or bidirectional-override character and no `<` `>`. A 404 is
  `NoSuchSessionException`; every other answer is an `IOException`, never a
  default. Leave out the device or the location from the sentence when it is null.
- The binding code is **typed by the user** from the desktop screen. Never read
  it from the QR (it is not there) or from anywhere else: a code the app fills
  in proves nothing. `claim` refuses anything but exactly two ASCII digits
  before sending. A wrong or missing code consumes the session on the server;
  the verdict is `devicePhoneNumberVerified: false`, reason
  `BINDING_CODE_MISMATCH` — start a new sign-in.

### Transport rules of `QrSessionClient` and `SessionTupleClient` (2026-12-10)

- The base URL must be `https://`. Plain `http://` only with the lab switch:
  `new QrSessionClient(3000, 5000, true)` / `new SessionTupleClient(3000, 3000, true)`
  (`allowInsecureHttp`, lab only, never in a release build). A base URL with a
  query, a fragment or userinfo is refused in every mode. The refusal is an
  `IOException` before any connection is opened.
- Redirects are never followed (`setInstanceFollowRedirects(false)`): a 3xx
  answer is an `IOException`, never a verdict or a status. The tenant key, the
  number and an operator token never reach a `Location`.

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, private builds, **a permissive (Apache-2.0/MIT) SDK option** for apps that cannot carry AGPL, L1/L2 SLA and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
