//
//  Heartbeat.swift
//  Feather
//
//  Created by samara on 23.04.2025.
//

import Foundation
import UIKit.UIApplication
import Combine
import IDevice

// MARK: - Class
// ـ♡ﮩ٨ـ heartbeat ♪₊˚
public class HeartbeatManager {
	static public let shared = HeartbeatManager()

	typealias IdevicePairingFile = OpaquePointer
	typealias RpPairingFileHandle = OpaquePointer
	typealias TcpProviderHandle = OpaquePointer
	typealias AdapterHandle = OpaquePointer
	typealias RemoteServerHandle = OpaquePointer
	typealias RsdHandshakeHandle = OpaquePointer
	typealias HeartbeatClientHandle = OpaquePointer

	/// What the lockdown heartbeat is doing now. Published on the main queue
	/// through `heartbeatStatusDidChange` whenever it changes.
	public enum Status: Equatable {
		/// The app selected another device transport.
		case disabled
		case idle
		case missingPairing
		/// The device refused this pairing (for example InvalidHostID).
		case invalidPairing(String)
		/// The lockdown port did not accept a connection.
		case unreachable(String)
		case connecting
		/// Time of the latest heartbeat from the device.
		case alive(Date)
		case failed(String)
	}

	public var fileManager = FileManager.default
	/// Owned by the heartbeat thread. Other clients create their own provider
	/// with `makeProvider()`, so a restart can never free one they still use.
	var provider: TcpProviderHandle?
	public var heartbeatThread: Thread?

	public var sessionId: UInt32? = nil
	public let ipAddress: String = "10.7.0.1"
	public let port: UInt16 = UInt16(LOCKDOWN_PORT)
	public let port_rsd: UInt16 = UInt16(49152)

	/// Guards the bookkeeping below. Never held across network or FFI work,
	/// and never taken by callers on the main thread: `start` only enqueues.
	public let restartLock = NSLock()
	public var isRestartInProgress = false
	public var restartBackoffTime: TimeInterval = 1.0
	public var restartWorkItem: DispatchWorkItem?
	public var firstRun = false

	/// Serial queue for every start, restart and stop decision.
	let controlQueue = DispatchQueue(label: "idevice.heartbeat.control", qos: .utility)
	private var _status: Status = .disabled
	var _isLegacyLockdownEnabled = false

	public var cancellable: AnyCancellable? // Combine

	// One important note is that if a user gets `InvalidHostID -9` from heartbeat
	// we need to ask them to reimport a fresh pairingfile,
	public init() {
		#if DEBUG
		idevice_init_logger(IdeviceLogLevel.init(3), Disabled, nil)
		#endif

		// On first start, just be a normal run, on second and onwards
		// we force restart it with a different sessionid. Ignored unless the
		// app selected the legacy lockdown transport.
		cancellable = NotificationCenter.default
			.publisher(for: UIApplication.willEnterForegroundNotification)
			.receive(on: DispatchQueue.main)
			.sink { [weak self] _ in
				guard let self, self.isLegacyLockdownEnabled else { return }
				let forceRestart = self.firstRun
				self.firstRun = true
				self.start(forceRestart)
			}
	}

	public var isRsd: Bool {
		if #available(iOS 17.4, *) {
			true
		} else {
			false
		}
	}

	/// Set by the app's transport selection. While false the heartbeat never
	/// connects; turning it off ends the running session.
	public var isLegacyLockdownEnabled: Bool {
		get { restartLock.locked { _isLegacyLockdownEnabled } }
		set {
			restartLock.locked { _isLegacyLockdownEnabled = newValue }
			if newValue {
				_setStatus(.idle, onlyIf: { $0 == .disabled })
			} else {
				stop()
			}
		}
	}

	public var status: Status {
		restartLock.locked { _status }
	}

	/// Returns (idevice) pairing file path
	/// - Returns: `Documents/Feather/pairingFile.plist`
	static public func pairingFile() -> String {
		FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!.appendingPathComponent("pairingFile.plist").relativePath
	}

	func _setStatus(_ status: Status, onlyIf condition: ((Status) -> Bool)? = nil) {
		let changed: Bool = restartLock.locked {
			if let condition, !condition(_status) { return false }
			guard _status != status else { return false }
			_status = status
			return true
		}
		guard changed else { return }
		DispatchQueue.main.async {
			NotificationCenter.default.post(name: .heartbeatStatusDidChange, object: status)
		}
	}
}

extension NSLock {
	/// `withLock` requires iOS 16; this package still supports iOS 15.
	func locked<T>(_ body: () throws -> T) rethrows -> T {
		lock()
		defer { unlock() }
		return try body()
	}
}
