//
//  Heartbeat+checks.swift
//  Feather
//
//  Created by samara on 29.04.2025.
//

import Foundation
import IDevice

// MARK: - Class extension: socket
extension HeartbeatManager {

    private static func legacyTunnelInterfaceIndex() -> UInt32? {
        var head: UnsafeMutablePointer<ifaddrs>?

        guard getifaddrs(&head) == 0, let first = head else {
            return nil
        }

        defer { freeifaddrs(head) }

        var indices = Set<UInt32>()
        var cursor: UnsafeMutablePointer<ifaddrs>? = first

        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }

            guard let address = entry.pointee.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_INET),
                  entry.pointee.ifa_flags & UInt32(IFF_UP) != 0
            else { continue }

            let name = String(cString: entry.pointee.ifa_name)

            guard name.hasPrefix("utun") else { continue }

            var host = [CChar](
                repeating: 0,
                count: Int(NI_MAXHOST)
            )

            guard getnameinfo(
                address,
                socklen_t(address.pointee.sa_len),
                &host,
                socklen_t(host.count),
                nil,
                0,
                NI_NUMERICHOST
            ) == 0 else { continue }

            guard String(cString: host).hasPrefix("10.7.") else {
                continue
            }

            let index = if_nametoindex(entry.pointee.ifa_name)

            if index != 0 {
                indices.insert(index)
            }
        }

        return indices.count == 1 ? indices.first : nil
    }

	/// Check connection to socket/tunnel
	/// - Returns: Tuple for connection status and error message (if any)
	public func checkSocketConnection(timeoutInSeconds: Double = 2.0, port overridePort: UInt16? = nil, bindLegacyTunnel: Bool = true) -> (isConnected: Bool, error: String?) {
		let port = overridePort ?? self.port
		let socketFD = socket(AF_INET, SOCK_STREAM, 0)
		if socketFD == -1 {
			return (false, "Failed to create socket")
		}
		
		defer {
			close(socketFD)
		}
		

        if #available(iOS 17.0, *) {
            // Preserve the newer transport.
        } else if bindLegacyTunnel,
                  ipAddress == "10.7.0.1",
                  port == self.port {
            guard var index = Self.legacyTunnelInterfaceIndex() else {
                return (false, "No unique LocalDevVPN interface")
            }

            guard setsockopt(
                socketFD,
                IPPROTO_IP,
                IP_BOUND_IF,
                &index,
                socklen_t(MemoryLayout<UInt32>.size)
            ) == 0 else {
                return (
                    false,
                    "Interface binding failed: " + String(cString: strerror(errno))
                )
            }
        }

		let flags = fcntl(socketFD, F_GETFL, 0)
		if flags == -1 {
			return (false, "Failed to get socket flags")
		}
		if fcntl(socketFD, F_SETFL, flags | O_NONBLOCK) == -1 {
			return (false, "Failed to set socket to non-blocking mode")
		}
		
		var addr = sockaddr_in()
		memset(&addr, 0, MemoryLayout.size(ofValue: addr))
		addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
		addr.sin_family = sa_family_t(AF_INET)
		addr.sin_port = CFSwapInt16HostToBig(port)
		
		guard inet_pton(AF_INET, ipAddress, &addr.sin_addr) == 1 else {
			return (false, "Invalid IP address format")
		}
		
		let connectResult = withUnsafePointer(to: &addr) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
				connect(socketFD, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
			}
		}
		
		if connectResult != 0 {
			if errno != EINPROGRESS {
				return (false, "Failed to connect: \(String(cString: strerror(errno)))")
			}
			
			var writeSet = fd_set()
			__darwin_fd_set(socketFD, &writeSet)
			
			var timeout = timeval()
			timeout.tv_sec = Int(timeoutInSeconds)
			timeout.tv_usec = __darwin_suseconds_t(Int((timeoutInSeconds - Double(timeout.tv_sec)) * 1_000_000))
			
			let selectResult = select(socketFD + 1, nil, &writeSet, nil, &timeout)
			
			if selectResult == 0 {
				return (false, "Connection timed out")
			} else if selectResult == -1 {
				return (false, "Select failed: \(String(cString: strerror(errno)))")
			}
			
			var error: Int32 = 0
			var len = socklen_t(MemoryLayout<Int32>.size)
			if getsockopt(socketFD, SOL_SOCKET, SO_ERROR, &error, &len) == -1 {
				return (false, "Failed to get socket options")
			}
			
			if error != 0 {
				return (false, "Connection failed: \(String(cString: strerror(error)))")
			}
		}
		
		return (true, nil)
	}
	/// Retrieves and reads pairing file (if any)
	/// - Returns: Pointer to pairing file
	func getPairing() -> IdevicePairingFile? {
		guard fileManager.fileExists(atPath: Self.pairingFile()) else {
			return nil
		}
		
		var pairingFile: IdevicePairingFile?
		
		guard idevice_pairing_file_read(Self.pairingFile(), &pairingFile) == nil else {
			return nil
		}
		
		return pairingFile
	}
	
	/// A new TCP provider for one client, from the saved pairing file. The
	/// caller owns it and must release it with `idevice_provider_free`.
	func makeProvider(label: String = "ZagStore-Lockdown") throws -> TcpProviderHandle {
		guard let pairingFile = getPairing() else {
			throw IDeviceSwiftError(message: "Missing Pairing")
		}
		var addr = sockaddr_in()
		memset(&addr, 0, MemoryLayout.size(ofValue: addr))
		addr.sin_family = sa_family_t(AF_INET)
		addr.sin_port = CFSwapInt16HostToBig(port)
		guard inet_pton(AF_INET, ipAddress, &addr.sin_addr) == 1 else {
			idevice_pairing_file_free(pairingFile)
			throw IDeviceSwiftError(message: "Invalid IP address")
		}
		var provider: TcpProviderHandle?
		// The call takes ownership of the pairing file; never reuse it.
		let result = withUnsafePointer(to: &addr) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
				idevice_tcp_provider_new($0, pairingFile, label, &provider)
			}
		}
		if let result {
			defer { idevice_error_free(result) }
			throw IDeviceSwiftError(result)
		}
		guard let provider else { throw IDeviceSwiftError(message: "Cannot create TCP provider") }
		return provider
	}
	
	func getPairingRsd() -> RpPairingFileHandle? {
		guard fileManager.fileExists(atPath: Self.pairingFile()) else {
			return nil
		}
		
		var pairingFile: RpPairingFileHandle?
		
		guard rp_pairing_file_read(Self.pairingFile(), &pairingFile) == nil else {
			return nil
		}
		
		return pairingFile
	}
}
