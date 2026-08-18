//
//  TLSManager.swift
//
//
//  Created by Roman Odyshew on 15.10.2023.
//

import Foundation
import Network

public class TLSManager {
    public var certificateProvider: () -> Result<CFArray?>
    public var secTrustClosure: ((SecTrust) -> Void)?

    public init(_ certificateProviderClosure: @escaping () -> Result<CFArray?>) {
        certificateProvider = certificateProviderClosure
    }

    func getNWParams(_ queue: DispatchQueue, timeout: Int = 60) -> Result<NWParameters> {
        var rawItems: CFArray?

        switch certificateProvider() {
        case let .Result(items):
            rawItems = items
        case let .Error(error):
            return .Error(error)
        }

        guard let items = rawItems as? [[String: Any]] else {
            return .Error(.unexpectedCertData)
        }

        // Extract the CFTypeRef representing the SecIdentity and check that cfIdentity type is SecIdentityGetTypeID, cause we should use force unwrap
        guard let cfIdentity = items.first?[kSecImportItemIdentity as String] as? CFTypeRef,
              CFGetTypeID(cfIdentity) == SecIdentityGetTypeID()
        else {
            return .Error(.extractCFTypeRefError)
        }

        let clientIdentity = cfIdentity as! SecIdentity // swift-rules-check: ignore — CF bridging after the CFGetTypeID guard above; 'as?' cannot bridge CFTypeRef→SecIdentity

        guard let secIdentity: sec_identity_t = sec_identity_create(clientIdentity) else {
            return .Error(.secIdentityCreateError)
        }

        let options = NWProtocolTLS.Options()

        // Accept legacy TLS from the TV. Some Android TV pairing servers (notably "PHILIPS 4K TV"
        // models) negotiate only TLS 1.0/1.1 and fail the handshake (-9824) against the system's
        // modern floor. This channel is LAN-only, skips certificate verification by design, and the
        // pairing protocol carries its own PIN-derived crypto — lowering the floor only restores
        // reachability for old TVs; modern sets still negotiate 1.2/1.3.
        sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv10)

        sec_protocol_options_set_verify_block(options.securityProtocolOptions, { [weak self] _, sec_trust, completionHandler in
            let serverTrust = sec_trust_copy_ref(sec_trust).takeRetainedValue()

            self?.secTrustClosure?(serverTrust)

            // not check and accept all certificates
            completionHandler(true)
        }, queue)

        sec_protocol_options_set_challenge_block(options.securityProtocolOptions, { _, completionHandler in
            completionHandler(secIdentity)
        }, queue)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = timeout
        // Enable TCP keep-alive on the control channel. Without it a silently-dropped idle connection
        // (NAT/router reaping the binding, or the TV going away without sending a FIN) is invisible to
        // the client until the next write — the socket keeps reporting `.ready` while commands go
        // nowhere. Periodic probes both surface a dead peer as a connection failure (so the consumer
        // can reconnect) and keep the NAT binding warm so healthy idle connections aren't reaped.
        // ~10s idle, then a probe every 5s; 3 unanswered probes ⇒ failure in ~25s.
        tcpOptions.enableKeepalive = true
        tcpOptions.keepaliveIdle = 10
        tcpOptions.keepaliveInterval = 5
        tcpOptions.keepaliveCount = 3

        return .Result(NWParameters(tls: options, tcp: tcpOptions))
    }
}
