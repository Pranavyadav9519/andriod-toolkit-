"""Check 2: does any app hold the mix of access that spyware needs?

A list of known names misses new or renamed spyware. This check looks at behaviour
instead: where an app came from, and what it is allowed to do. It gives leads, not
proof, because honest apps can hold the same access.
"""

from ..findings import CheckResult, Finding, Severity

P = "android.permission."
PRIVATE_DATA = {
    "text messages": {P + "READ_SMS", P + "RECEIVE_SMS", P + "RECEIVE_MMS"},
    "call history": {P + "READ_CALL_LOG", P + "PROCESS_OUTGOING_CALLS"},
    "contacts": {P + "READ_CONTACTS"},
    "microphone": {P + "RECORD_AUDIO"},
    "camera": {P + "CAMERA"},
    "location": {
        P + "ACCESS_FINE_LOCATION",
        P + "ACCESS_COARSE_LOCATION",
        P + "ACCESS_BACKGROUND_LOCATION",
    },
}

# Installers that are real app stores. Anything else, or nothing, is "outside a store".
APP_STORES = {
    "com.android.vending",  # Google Play
    "com.sec.android.app.samsungapps",  # Samsung Galaxy Store
    "com.xiaomi.mipicks",  # Xiaomi GetApps
    "com.huawei.appmarket",  # Huawei AppGallery
    "com.heytap.market",  # Oppo, OnePlus and Realme
    "com.vivo.appstore",  # Vivo
    "com.amazon.venezia",  # Amazon Appstore
    "org.fdroid.fdroid",  # F-Droid
}

MANY_FOR_SIDELOADED = 3
MANY_FOR_STORE = 5


def private_data(app):
    """The kinds of private data this app has been allowed to use."""
    return [name for name, permissions in PRIVATE_DATA.items() if permissions & app.granted]


def rate(from_store, kinds, accessibility, admin, notifications):
    """Turn the facts about one app into a severity, or None for nothing to report."""
    if not from_store:
        if accessibility or kinds >= MANY_FOR_SIDELOADED:
            return Severity.HIGH
        if admin or notifications:
            return Severity.MEDIUM
        return Severity.LOW if kinds else None
    if accessibility:
        return Severity.MEDIUM
    if admin or notifications or kinds >= MANY_FOR_STORE:
        return Severity.LOW
    return None


def check_risky_access(phone):
    result = CheckResult()
    for label, names in (
        ("accessibility access", phone.accessibility),
        ("device admin access", phone.device_admins),
        ("notification access", phone.notification_listeners),
    ):
        if names is None:
            result.not_checked.append(f"Which apps have {label}: missing or in an unknown format.")

    accessibility = phone.accessibility or set()
    admins = phone.device_admins or set()
    listeners = phone.notification_listeners or set()

    for app in phone.apps.values():
        # Apps that came with the phone hold wide access by design.
        if app.system or not app.installed:
            continue
        kinds = private_data(app)
        from_store = app.installer in APP_STORES
        severity = rate(
            from_store, len(kinds), app.name in accessibility, app.name in admins, app.name in listeners
        )
        if severity is None:
            continue

        reasons = []
        if not from_store:
            reasons.append(
                f"Installed by {app.installer}, which is not a known app store."
                if app.installer
                else "Android has no record of which store installed it."
            )
        if app.name in accessibility:
            reasons.append("Accessibility is on: it can read the screen and press buttons.")
        if app.name in admins:
            reasons.append("It is a device admin: it can lock the phone and is harder to remove.")
        if app.name in listeners:
            reasons.append("It can read every notification, including message previews.")
        if kinds:
            reasons.append("Allowed to use: " + ", ".join(kinds) + ".")
        if app.first_installed:
            reasons.append(f"First installed: {app.first_installed}.")

        result.findings.append(
            Finding(
                severity,
                app.name,
                "App from outside a store with sensitive access"
                if not from_store
                else "Store app with powerful access",
                reasons,
                "Do you recognise this app, and did you turn this access on yourself?",
            )
        )

    # Special access held by something that is not in the app list deserves a look.
    for name in sorted((accessibility | admins | listeners) - phone.apps.keys()):
        result.findings.append(
            Finding(
                Severity.MEDIUM,
                name,
                "Special access held by an app missing from the app list",
                ["Android lists it as having special access, but not as an installed app."],
                "It may be left over from a removed app. Collect again and compare.",
            )
        )
    return result
