//
//  Heartbeat+start.swift
//  Feather
//

import Foundation
import UIKit
import OSLog
import IDevice

// MARK: - Class extension: start
extension HeartbeatManager {
	// MARK: - RSD State

	private static var _adapter: AdapterHandle?
	private static var _handshake: RsdHandshakeHandle?

	var adapter: AdapterHandle? {
		get { Self._adapter }
		set { Self._adapter = newValue }
	}

	var handshake: RsdHandshakeHandle? {
		get { Self._handshake }
		set { Self._handshake = newValue }
	}

	// MARK: - Start

	/// Starts (or with `forceRestart`, replaces) the lockdown heartbeat.
	/// Safe on any thread: it only enqueues work and never waits for a lock
	/// held during network activity.
	public func start(_ forceRestart: Bool = false) {
		guard !isRsd else {
			return
		}
		controlQueue.async { [weak self] in
			self?._start(forceRestart)
		}
	}

	/// Ends the current session. The device thread exits at its next reply.
	public func stop() {
		controlQueue.async { [weak self] in
			guard let self else { return }
			self.restartLock.locked {
				self.restartWorkItem?.cancel()
				self.restartWorkItem = nil
				self.sessionId = nil
				self.isRestartInProgress = false
				self.restartBackoffTime = 1.0
			}
			self._setStatus(.disabled)
		}
	}

	private func _start(_ forceRestart: Bool) {
		dispatchPrecondition(condition: .onQueue(controlQueue))
		guard isLegacyLockdownEnabled else {
			_setStatus(.disabled)
			return
		}

		let session: UInt32? = restartLock.locked {
			restartWorkItem?.cancel()
			restartWorkItem = nil

			let existingThreadIsActive = heartbeatThread?.isExecuting ?? false
			if isRestartInProgress && !forceRestart {
				Logger.heartbeat.debug("Restart already in progress, ignoring call")
				return nil
			}
			if existingThreadIsActive && !forceRestart {
				Logger.heartbeat.info("Heartbeat thread already running")
				return nil
			}
			if forceRestart {
				Logger.heartbeat.info("Forcing heartbeat restart with new session ID")
				adapter = nil
				handshake = nil
			}
			// A new identifier supersedes any running loop; it exits on its
			// next exchange instead of competing with this session.
			let next = arc4random()
			sessionId = next
			isRestartInProgress = true
			return next
		}
		guard let session else { return }

		let thread = Thread { [weak self] in
			self?._establishHeartbeat(session: session)
		}
		thread.name = "idevice-heartbeat"
		thread.qualityOfService = .utility
		restartLock.locked { heartbeatThread = thread }
		thread.start()
		Logger.heartbeat.info("Started new heartbeat thread")
	}

	private func _isCurrent(_ session: UInt32) -> Bool {
		restartLock.locked { sessionId == session }
	}

	// MARK: - Restart

	private func _scheduleRestart(after session: UInt32) {
		let delay: TimeInterval? = restartLock.locked {
			guard sessionId == session, _isLegacyLockdownEnabled else { return nil }
			isRestartInProgress = false
			restartBackoffTime = min(restartBackoffTime * 1.5, 30.0)
			return restartBackoffTime
		}
		guard let delay else { return }

		let workItem = DispatchWorkItem { [weak self] in
			guard let self, self._isCurrent(session) else { return }
			self._start(false)
		}
		restartLock.locked { restartWorkItem = workItem }

		Logger.heartbeat.info("Scheduling restart in \(delay) seconds")
		controlQueue.asyncAfter(deadline: .now() + delay, execute: workItem)
	}

	private func _finishWithoutRetry(_ session: UInt32, status: Status) {
		let current: Bool = restartLock.locked {
			guard sessionId == session else { return false }
			isRestartInProgress = false
			return true
		}
		if current { _setStatus(status) }
	}

	// MARK: - Establish

	private func _establishHeartbeat(session: UInt32) {
		guard _isCurrent(session) else { return }

		guard fileManager.fileExists(atPath: Self.pairingFile()) else {
			_finishWithoutRetry(session, status: .missingPairing)
			return
		}
		guard let pairingFile = getPairing() else {
			_finishWithoutRetry(session, status: .invalidPairing("The pairing file could not be read."))
			return
		}

		_setStatus(.connecting)
		let socket = checkSocketConnection()
		guard socket.isConnected else {
			idevice_pairing_file_free(pairingFile)
			Logger.heartbeat.error("Socket connection failed")
			guard _isCurrent(session) else { return }
			_setStatus(.unreachable(socket.error ?? "Connection failed"))
			_scheduleRestart(after: session)
			return
		}

		_startHeartbeat(pairingFile: pairingFile, session: session)
	}

	// MARK: - RSD Tunnel

	internal func ensureRSDTunnel() -> Bool {
		guard !isRestartInProgress else {
			return true
		}

		isRestartInProgress = true
		restartLock.lock()
		defer { restartLock.unlock() }

		guard let pairingFile = getPairingRsd() else {
			Logger.heartbeat.error("RSD pairing file not found")
			isRestartInProgress = false
			return false
		}

		var addr = sockaddr_in()
		memset(&addr, 0, MemoryLayout.size(ofValue: addr))
		addr.sin_family = sa_family_t(AF_INET)
		addr.sin_port = CFSwapInt16HostToBig(port_rsd)

		guard inet_pton(AF_INET, ipAddress, &addr.sin_addr) == 1 else {
			Logger.heartbeat.error("Invalid IP address")
			isRestartInProgress = false
			return false
		}

		var newAdapter: AdapterHandle?
		var newHandshake: RsdHandshakeHandle?

		let result = withUnsafePointer(to: &addr) {
			$0.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { ptr in
				tunnel_create_rppairing(
					ptr,
					socklen_t(MemoryLayout<sockaddr_in>.size),
					"IdeviceKit",
					pairingFile,
					nil,
					nil,
					&newAdapter,
					&newHandshake
				)
			}
		}

		if let err = result {
			let error = IDeviceSwiftError(err)
			Logger.heartbeat.error("\(error): \(err.pointee.code)")
			isRestartInProgress = false
			return false
		}

		if let oldHandshake = handshake {
			rsd_handshake_free(oldHandshake)
		}
		if let oldAdapter = adapter {
			adapter_free(oldAdapter)
		}

		adapter = newAdapter
		handshake = newHandshake

		rp_pairing_file_free(pairingFile)

		isRestartInProgress = false

		return true
	}

	// MARK: - Start Heartbeat

	private func _startHeartbeat(pairingFile: IdevicePairingFile, session: UInt32) {
		var addr = sockaddr_in()
		memset(&addr, 0, MemoryLayout.size(ofValue: addr))
		addr.sin_family = sa_family_t(AF_INET)
		addr.sin_port = CFSwapInt16HostToBig(port)

		guard inet_pton(AF_INET, ipAddress, &addr.sin_addr) == 1 else {
			idevice_pairing_file_free(pairingFile)
			Logger.heartbeat.error("Invalid IP address")
			_finishWithoutRetry(session, status: .failed("Invalid device address"))
			return
		}

		// The provider is local to this session and released when it ends.
		var provider: TcpProviderHandle?
		let result = withUnsafePointer(to: &addr) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
				idevice_tcp_provider_new(sockaddrPtr, pairingFile, "SS-Provider", &provider)
			}
		}

		if let result {
			let message = IDeviceSwiftError(result).description
			idevice_error_free(result)
			Logger.heartbeat.error("Failed to create TCP provider")
			guard _isCurrent(session) else { return }
			_setStatus(.failed(message))
			_scheduleRestart(after: session)
			return
		}
		guard let provider else { return }
		defer { idevice_provider_free(provider) }

		var heartbeatClient: HeartbeatClientHandle?
		let hbConnectResult = heartbeat_connect(provider, &heartbeatClient)

		if let hbConnectResult {
			let error = IDeviceSwiftError(hbConnectResult)
			idevice_error_free(hbConnectResult)
			Logger.heartbeat.error("Failed to start heartbeat client")
			guard _isCurrent(session) else { return }
			if error.isInvalidHostID {
				// The device no longer trusts this pairing. Retrying cannot help.
				_finishWithoutRetry(session, status: .invalidPairing(error.description))
				DispatchQueue.main.async {
					NotificationCenter.default.post(name: .heartbeatInvalidHost, object: nil)
				}
			} else {
				_setStatus(.failed(error.description))
				_scheduleRestart(after: session)
			}
			return
		}
		guard let heartbeatClient else { return }

		restartLock.locked {
			if sessionId == session {
				restartBackoffTime = 1.0
				isRestartInProgress = false
			}
		}

		_runHeartbeatLoop(heartbeatClient: heartbeatClient, session: session)
	}

	// MARK: - Loop

	private func _runHeartbeatLoop(
		heartbeatClient: HeartbeatClientHandle,
		session: UInt32
	) {
		defer { heartbeat_client_free(heartbeatClient) }
		var currentInterval: UInt64 = 15

		while _isCurrent(session) {
			var nextInterval: UInt64 = 0

			let marcoResult = heartbeat_get_marco(
				heartbeatClient,
				currentInterval,
				&nextInterval
			)

			if let marcoResult {
				let message = IDeviceSwiftError(marcoResult).description
				idevice_error_free(marcoResult)
				Logger.heartbeat.error("heartbeat_get_marco failed")
				guard _isCurrent(session) else { return }
				_setStatus(.failed(message))
				_scheduleRestart(after: session)
				return
			}
			guard _isCurrent(session) else { return }

			_setStatus(.alive(Date()))
			DispatchQueue.main.async {
				NotificationCenter.default.post(name: .heartbeat, object: nil)
			}

			currentInterval = nextInterval + 5

			let poloResult = heartbeat_send_polo(heartbeatClient)

			if let poloResult {
				let message = IDeviceSwiftError(poloResult).description
				idevice_error_free(poloResult)
				Logger.heartbeat.error("heartbeat_send_polo failed")
				guard _isCurrent(session) else { return }
				_setStatus(.failed(message))
				_scheduleRestart(after: session)
				return
			}
		}
	}
}
