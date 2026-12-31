import Foundation
import UIKit

/// Authorized DroidCheck Monitor iOS / iPadOS Agent.
///
/// Platform Restrictions:
/// - Apple iOS/iPadOS does NOT allow third-party apps to enumerate installed apps
///   or read other apps' private sandboxes.
/// - Full app/system forensics requires authorized desktop backup import.
/// - This agent collects only standard, user-consented device health telemetry.
final class DroidCheckIOSAgent {
    func collectHealth(deviceId: String) -> [String: Any] {
        UIDevice.current.isBatteryMonitoringEnabled = true
        let level = UIDevice.current.batteryLevel
        let batteryPercent = level >= 0 ? Int(level * 100) : nil
        var payload: [String: Any] = [
            "device_id": deviceId,
            "os_version": "iOS \(UIDevice.current.systemVersion)",
            "connectivity": "online"
        ]
        if let batteryPercent {
            payload["battery_percent"] = batteryPercent
        }
        return payload
    }
}
