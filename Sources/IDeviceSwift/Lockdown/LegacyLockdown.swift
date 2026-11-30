//
//  LegacyLockdown.swift
//  IDeviceKit
//
//  Device services over the classic lockdown transport (pairing file +
//  LocalDevVPN), for systems without RemotePairing. Every operation opens
//  its own provider and connections and releases them before returning, so
//  operations never share handles with the heartbeat or with each other.
//
//  All functions block on network I/O. Never call them on the main thread;
//  callers run them on worker threads with a deadline.
//

import Foundation
import IDevice

public enum LegacyLockdown {
	typealias ProviderHandle = OpaquePointer
	typealias LockdownHandle = OpaquePointer
	typealias InstallationProxyHandle = OpaquePointer
	typealias AfcHandle = OpaquePointer
	typealias AfcFileHandle = OpaquePointer
	typealias MisagentHandle = OpaquePointer
	typealias SpringBoardHandle = OpaquePointer

	public struct Failure: Error, LocalizedError, Equatable, Sendable {
		public enum Kind: String, Sendable {
			case missingPairing
			case invalidPairing
			/// The lockdown port did not accept a connection (VPN off or unreachable).
			case unreachable
			/// The device refused this pairing's host (re-pairing required).
			case pairingRejected
			case timedOut
			case service
			case installation
			case refused
		}
		public let kind: Kind
		public let message: String

		public init(_ kind: Kind, _ message: String) {
			self.kind = kind
			self.message = message
		}

		public var errorDescription: String? { message }
	}

	/// Values read over an authenticated lockdown session. The UDID is only
	/// reported after the device accepted this pairing's host certificate.
	public struct DeviceInfo: Equatable, Sendable {
		public let udid: String
		public let name: String
		public let productType: String
		public let productVersion: String
		public let buildVersion: String
		public let deviceClass: String
		/// nil when the device does not report Developer Mode.
		public let developerModeEnabled: Bool?
	}

	public struct AppRecord: Equatable, Sendable {
		public let bundleID: String
		public let version: String
		public let build: String
		public let name: String
		public let executable: String
		public let minimumOSVersion: String
		public let applicationType: String
		public let signerIdentity: String
	}

	public enum InstallEvent: Equatable, Sendable {
		case sessionVerified
		case installing(upgrade: Bool)
		case uploading(Int)
		case staged
		/// The Upgrade request for the running app was handed to the device.
		case upgradeSubmitted
		case progress(Int)
	}

	// MARK: Pairing

	/// Whether the idevice library itself accepts the record at `path`.
	public static func libraryAcceptsPairing(at path: String) -> Bool {
		var pairing: OpaquePointer?
		guard let error = idevice_pairing_file_read(path, &pairing) else {
			if let pairing { idevice_pairing_file_free(pairing) }
			return pairing != nil
		}
		idevice_error_free(error)
		return false
	}

	// MARK: Reachability

	/// A connect-only check of the lockdown port through LocalDevVPN.
	public static func reachability(timeout: TimeInterval = 2) -> (reachable: Bool, error: String?) {
		let result = HeartbeatManager.shared.checkSocketConnection(timeoutInSeconds: timeout)
		return (result.isConnected, result.error)
	}

	// MARK: Operations

	/// Session-authenticated device identity and Developer Mode state.
	public static func deviceInfo() throws -> DeviceInfo {
		try withProvider { provider in
			try withLockdownSession(provider) { client in
				let values = try value(client, key: nil, domain: nil) as? [String: Any] ?? [:]
				guard let udid = values["UniqueDeviceID"] as? String, !udid.isEmpty else {
					throw Failure(.service, "The device did not report its identifier.")
				}
				let developerMode = (try? value(client, key: "DeveloperModeStatus", domain: "com.apple.security.mac.amfi")) as? Bool
				return DeviceInfo(
					udid: udid,
					name: values["DeviceName"] as? String ?? "",
					productType: values["ProductType"] as? String ?? "",
					productVersion: values["ProductVersion"] as? String ?? "",
					buildVersion: values["BuildVersion"] as? String ?? "",
					deviceClass: values["DeviceClass"] as? String ?? "",
					developerModeEnabled: developerMode
				)
			}
		}
	}

	/// User apps from installation_proxy, with the same fields as the
	/// RemotePairing inventory.
	public static func installedApps() throws -> [AppRecord] {
		try withProvider { provider in
			var client: InstallationProxyHandle?
			try check(installation_proxy_connect(provider, &client), .service)
			guard let client else { throw Failure(.service, "installation_proxy did not connect.") }
			defer { installation_proxy_client_free(client) }

			var raw: UnsafeMutableRawPointer?
			var count = 0
			try check(installation_proxy_get_apps(client, "User", nil, 0, &raw, &count), .service)
			guard let raw else { return [] }
			let nodes = raw.bindMemory(to: plist_t?.self, capacity: count)
			// The nodes, then the outer array (a boxed slice, so length is capacity).
			defer {
				idevice_plist_array_free(nodes, UInt(count))
				idevice_outer_slice_free(raw, UInt(count))
			}
			return UnsafeBufferPointer(start: nodes, count: count).compactMap { node in
				guard let node, let values = plistObject(node) as? [String: Any],
				      let bundleID = values["CFBundleIdentifier"] as? String, !bundleID.isEmpty else { return nil }
				return AppRecord(
					bundleID: bundleID,
					version: values["CFBundleShortVersionString"] as? String ?? "",
					build: values["CFBundleVersion"] as? String ?? "",
					name: values["CFBundleDisplayName"] as? String ?? values["CFBundleName"] as? String ?? "",
					executable: values["CFBundleExecutable"] as? String ?? "",
					minimumOSVersion: values["MinimumOSVersion"] as? String ?? "",
					applicationType: values["ApplicationType"] as? String ?? "",
					signerIdentity: values["SignerIdentity"] as? String ?? ""
				)
			}
		}
	}

	/// Installed provisioning profiles, exactly as misagent returns them.
	public static func copyProfiles() throws -> [Data] {
		try withProvider { provider in
			try withMisagent(provider) { client in
				var profiles: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?
				var lengths: UnsafeMutablePointer<Int>?
				var count = 0
				try check(misagent_copy_all(client, &profiles, &lengths, &count), .service)
				guard let profiles, let lengths else { return [] }
				defer { misagent_free_profiles(profiles, lengths, count) }
				return (0..<count).compactMap { index in
					profiles[index].map { Data(bytes: $0, count: lengths[index]) }
				}
			}
		}
	}

	public static func installProfile(_ profile: Data) throws {
		guard !profile.isEmpty else { throw Failure(.refused, "The provisioning profile is empty.") }
		try withProvider { provider in
			try withMisagent(provider) { client in
				try profile.withUnsafeBytes { bytes in
					try check(misagent_install(client, bytes.bindMemory(to: UInt8.self).baseAddress, profile.count), .service)
				}
			}
		}
	}

	public static func uninstall(bundleID: String) throws {
		guard !bundleID.isEmpty else { throw Failure(.refused, "No bundle identifier.") }
		try withProvider { provider in
			var client: InstallationProxyHandle?
			try check(installation_proxy_connect(provider, &client), .service)
			guard let client else { throw Failure(.service, "installation_proxy did not connect.") }
			defer { installation_proxy_client_free(client) }
			try check(installation_proxy_uninstall(client, bundleID, nil), .installation)
		}
	}

	/// PNG data of an installed app's home-screen icon.
	public static func icon(bundleID: String) throws -> Data {
		try withProvider { provider in
			var client: SpringBoardHandle?
			try check(springboard_services_connect(provider, &client), .service)
			guard let client else { throw Failure(.service, "SpringBoard services did not connect.") }
			defer { springboard_services_free(client) }
			var raw: UnsafeMutableRawPointer?
			var length = 0
			try check(springboard_services_get_icon(client, bundleID, &raw, &length), .service)
			guard let raw, length > 0 else { throw Failure(.service, "No icon was returned.") }
			defer { idevice_data_free(raw.assumingMemoryBound(to: UInt8.self), UInt(length)) }
			return Data(bytes: raw, count: length)
		}
	}

	/// Stages `ipa` through AFC and installs or upgrades it. `upgrade`
	/// replaces the installed app of the same bundle identifier in place.
	public static func install(
		ipa: URL,
		upgrade: Bool,
		events: @escaping (InstallEvent) -> Void
	) throws {
		let size = (try? ipa.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
		guard size > 0 else { throw Failure(.refused, "The signed IPA is missing or empty.") }
		let remote = "PublicStaging/zagstore-\(UUID().uuidString).ipa"

		try withProvider { provider in
			// Confirms the device accepts this pairing before any upload.
			try withLockdownSession(provider) { _ in }
			events(.sessionVerified)
			events(.installing(upgrade: upgrade))

			try stage(ipa, size: size, to: remote, provider: provider) { events(.uploading($0)) }
			events(.staged)

			var client: InstallationProxyHandle?
			try check(installation_proxy_connect(provider, &client), .service)
			guard let client else { throw Failure(.service, "installation_proxy did not connect.") }
			defer { installation_proxy_client_free(client) }

			let box = ProgressBox(events)
			let context = Unmanaged.passRetained(box)
			defer { context.release() }
			if upgrade { events(.upgradeSubmitted) }
			let result = remote.withCString { path in
				upgrade
					? installation_proxy_upgrade_with_callback(client, path, nil, legacyInstallProgress, context.toOpaque())
					: installation_proxy_install_with_callback(client, path, nil, legacyInstallProgress, context.toOpaque())
			}
			try check(result, .installation)
		}
	}

	// MARK: Internals

	private static func stage(_ ipa: URL, size: Int, to remote: String, provider: ProviderHandle, progress: (Int) -> Void) throws {
		var afc: AfcHandle?
		try check(afc_client_connect(provider, &afc), .service)
		guard let afc else { throw Failure(.service, "AFC did not connect.") }
		defer { afc_client_free(afc) }
		// Succeeds when the folder already exists.
		if let error = afc_make_directory(afc, "PublicStaging") { idevice_error_free(error) }

		var file: AfcFileHandle?
		try check(afc_file_open(afc, remote, AfcWrOnly, &file), .service)
		guard let file else { throw Failure(.service, "The staged IPA could not be opened on the device.") }
		var closed = false
		defer { if !closed, let error = afc_file_close(file) { idevice_error_free(error) } }

		// Stream in 1 MB chunks: an IPA is never held in memory whole.
		let input = try FileHandle(forReadingFrom: ipa)
		defer { try? input.close() }
		var written = 0
		var lastPercent = -1
		while true {
			let chunk = try input.read(upToCount: 1 << 20) ?? Data()
			if chunk.isEmpty { break }
			try chunk.withUnsafeBytes { bytes in
				try check(afc_file_write(file, bytes.bindMemory(to: UInt8.self).baseAddress, chunk.count), .service)
			}
			written += chunk.count
			let percent = min(100, written * 100 / size)
			if percent != lastPercent {
				lastPercent = percent
				progress(percent)
			}
		}
		closed = true
		try check(afc_file_close(file), .service)
		guard written == size else {
			throw Failure(.service, "Signed IPA staging length mismatch: expected \(size), wrote \(written).")
		}
		// The device itself must report the complete length before installd
		// is asked to replace anything.
		var info = AfcFileInfo()
		try check(afc_get_file_info(afc, remote, &info), .service)
		let remoteSize = info.size
		afc_file_info_free(&info)
		guard remoteSize == size else {
			throw Failure(.service, "Device-side IPA length mismatch: expected \(size), found \(remoteSize).")
		}
	}

	private static func withProvider<T>(_ body: (ProviderHandle) throws -> T) throws -> T {
		guard FileManager.default.fileExists(atPath: HeartbeatManager.pairingFile()) else {
			throw Failure(.missingPairing, "No pairing file is installed.")
		}
		// Fail fast when LocalDevVPN is off rather than wait for a TCP timeout.
		let reachable = reachability()
		guard reachable.reachable else {
			throw Failure(.unreachable, "Unable to reach the device's services at 10.7.0.1 (\(reachable.error ?? "no answer")). Make sure LocalDevVPN is connected.")
		}
		let provider: ProviderHandle
		do {
			provider = try HeartbeatManager.shared.makeProvider()
		} catch {
			throw Failure(.invalidPairing, "The pairing file could not be loaded: \(error.localizedDescription)")
		}
		defer { idevice_provider_free(provider) }
		return try body(provider)
	}

	private static func withLockdownSession<T>(_ provider: ProviderHandle, _ body: (LockdownHandle) throws -> T) throws -> T {
		var client: LockdownHandle?
		try check(lockdownd_connect(provider, &client), .service)
		guard let client else { throw Failure(.service, "lockdownd did not connect.") }
		defer { lockdownd_client_free(client) }

		var pairing: OpaquePointer?
		try check(idevice_provider_get_pairing_file(provider, &pairing), .invalidPairing)
		guard let pairing else { throw Failure(.invalidPairing, "The pairing file could not be loaded.") }
		defer { idevice_pairing_file_free(pairing) }
		// The session is TLS with this pairing's host certificate: success is
		// the device's proof that it still trusts the host.
		if let error = lockdownd_start_session(client, pairing) {
			let failure = IDeviceSwiftError(error)
			idevice_error_free(error)
			if failure.isInvalidHostID || failure.description.localizedCaseInsensitiveContains("PairingDialogResponsePending") {
				throw Failure(.pairingRejected, "The device no longer trusts this pairing file. Generate a new one and import it.")
			}
			throw Failure(.service, "Lockdown session failed: \(failure.description)")
		}
		return try body(client)
	}

	private static func withMisagent<T>(_ provider: ProviderHandle, _ body: (MisagentHandle) throws -> T) throws -> T {
		var client: MisagentHandle?
		try check(misagent_connect(provider, &client), .service)
		guard let client else { throw Failure(.service, "misagent did not connect.") }
		defer { misagent_client_free(client) }
		return try body(client)
	}

	private static func value(_ client: LockdownHandle, key: String?, domain: String?) throws -> Any? {
		var node: plist_t?
		let error: UnsafeMutablePointer<IdeviceFfiError>? = key.withOptionalCString { key in
			domain.withOptionalCString { domain in
				lockdownd_get_value(client, key, domain, &node)
			}
		}
		try check(error, .service)
		guard let node else { return nil }
		defer { plist_free(node) }
		return plistObject(node)
	}

	/// Converts one plist node to Foundation values through XML.
	private static func plistObject(_ node: plist_t) -> Any? {
		var xml: UnsafeMutablePointer<CChar>?
		var length: UInt32 = 0
		plist_to_xml(node, &xml, &length)
		guard let xml else { return nil }
		defer { plist_mem_free(xml) }
		let data = Data(bytes: xml, count: Int(length))
		return try? PropertyListSerialization.propertyList(from: data, format: nil)
	}

	private static func check(_ error: UnsafeMutablePointer<IdeviceFfiError>?, _ kind: Failure.Kind) throws {
		guard let error else { return }
		let failure = IDeviceSwiftError(error)
		idevice_error_free(error)
		if failure.isInvalidHostID {
			throw Failure(.pairingRejected, "The device no longer trusts this pairing file. Generate a new one and import it.")
		}
		throw Failure(kind, failure.description)
	}
}

private final class ProgressBox {
	let events: (LegacyLockdown.InstallEvent) -> Void
	init(_ events: @escaping (LegacyLockdown.InstallEvent) -> Void) { self.events = events }
}

private func legacyInstallProgress(_ progress: UInt64, _ context: UnsafeMutableRawPointer?) {
	guard let context else { return }
	let box = Unmanaged<ProgressBox>.fromOpaque(context).takeUnretainedValue()
	box.events(.progress(Int(min(progress, 100))))
}

private extension Optional where Wrapped == String {
	func withOptionalCString<R>(_ body: (UnsafePointer<CChar>?) -> R) -> R {
		switch self {
		case .some(let value): return value.withCString { body($0) }
		case .none: return body(nil)
		}
	}
}
