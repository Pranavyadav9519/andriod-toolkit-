"""Made-up phone data in the layout Android prints. No real person's phone is in here."""

PACKAGES = """\
Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        1a2b com.example.notes/.Main filter 3c4d

Packages:
  Package [com.example.notes] (aaa1):
    userId=10101
    pkgFlags=[ HAS_CODE ALLOW_BACKUP ]
    installerPackageName=com.android.vending
    requested permissions:
      android.permission.CAMERA
      android.permission.READ_SMS
    install permissions:
      android.permission.INTERNET: granted=true
    User 0: ceDataInode=1 installed=true hidden=false
      firstInstallTime=2026-01-02 10:00:00
      runtime permissions:
        android.permission.CAMERA: granted=true, flags=[ USER_SET ]
        android.permission.READ_SMS: granted=false, flags=[ USER_SET ]
  Package [com.example.syncservice] (aaa2):
    userId=10102
    pkgFlags=[ HAS_CODE ]
    installerPackageName=com.google.android.packageinstaller
    User 0: ceDataInode=2 installed=true hidden=false
      runtime permissions:
        android.permission.READ_SMS: granted=true
        android.permission.READ_CALL_LOG: granted=true
        android.permission.RECORD_AUDIO: granted=true
        android.permission.ACCESS_FINE_LOCATION: granted=true
  Package [com.android.phone] (aaa3):
    sharedUser=SharedUserSetting{cb92b86 android.uid.phone/1001}
    pkgFlags=[ SYSTEM HAS_CODE ]
    User 0: ceDataInode=3 installed=true hidden=false
  Package [com.example.halfhidden] (aaa4):
    sharedUser=SharedUserSetting{dd92b86 com.example.shared/10104}
    pkgFlags=[ HAS_CODE ]
    installerPackageName=null
    User 0: ceDataInode=4 installed=true hidden=false
  Package [com.mxspy] (aaa5):
    userId=10105
    pkgFlags=[ HAS_CODE ]
    User 0: ceDataInode=5 installed=false hidden=false
    User 10: ceDataInode=5 installed=true hidden=false

Hidden system packages:
  Package [com.example.notes] (bbb1):
    pkgFlags=[ SYSTEM HAS_CODE ]
    User 0: ceDataInode=1 installed=true hidden=false

Shared users:
  SharedUser [android.uid.phone] (ccc1):
    appId=1001
    install permissions:
      android.permission.READ_SMS: granted=true
  SharedUser [com.example.shared] (ccc2):
    appId=10104
    User 0:
      runtime permissions:
        android.permission.READ_SMS: granted=true
        android.permission.READ_CONTACTS: granted=true
        android.permission.RECORD_AUDIO: granted=true
"""

ACCESSIBILITY = """\
User state[
     attributes:{id=0, touchExplorationEnabled=false}
     Bound services:{Service[label=Sync, feedbackType[FEEDBACK_SPOKEN]]}
     Enabled services:{{com.example.syncservice/com.example.syncservice.Reader}, {com.example.notes/.Helper}}
     Binding services:{}
     Crashed services:{{com.example.crashed/.Service}}
"""

ACCESSIBILITY_OLD = """\
User state[attributes:{id=0, currentUser=true
  }
  installed services: {
    0 : com.example.installed/.OnlyInstalled
  }
  enabled services: {
    0 : com.example.syncservice/.Reader
  }
  binding services: {
  }
"""

DEVICE_POLICY = """\
Current Device Policy Manager state:

  Enabled Device Admins (User 0, provisioningState: 0):
    com.example.syncservice/.Admin:
      uid=10102
      policies:
        force-lock
      com.example.nested/.NotAnAdmin:

    mPasswordOwner=-1
"""

LISTENER_SETTING = "com.example.syncservice/com.example.syncservice.Listener:com.example.watch/.L\n"

LISTENER_SECTION = """\
  Notification listeners:
    Allowed notification listeners:
      com.example.allowed/.NotRunning
    All notification listeners (1) enabled for current profiles:
      ComponentInfo{com.example.syncservice/com.example.syncservice.Listener}
    Live notification listeners (1):
      ManagedServiceInfo[component=ComponentInfo{com.example.live/.Other}]
"""


def bugreport():
    def section(name, body):
        line = "-" * 79
        return (
            f"{line}\nDUMP OF SERVICE {name}:\n{body}\n"
            f"--------- 0.05s was the duration of dumpsys {name}, ending at: 2026-01-01\n"
        )

    return "".join(
        [
            "[ro.product.model]: [Test Phone]\n[ro.build.version.release]: [16]\n",
            section("CRITICAL notification", "  mMaxPackageEnqueueRate=5.0"),
            section("package_native", "decoy"),
            section("package", PACKAGES),
            section("accessibility", ACCESSIBILITY),
            section("device_policy", DEVICE_POLICY),
            section("notification", LISTENER_SECTION),
        ]
    )
